package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/rydzu/ainfra/lb/pkg/model"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

// snapshotServer serves a mutable model.Snapshot over HTTP so tests can drive
// Engine.syncState across successive registry states.
type snapshotServer struct {
	mu     sync.Mutex
	snap   model.Snapshot
	status int
	body   string
	auth   []string
}

func (s *snapshotServer) set(snap model.Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snap = snap
}

func (s *snapshotServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	snap, status, body := s.snap, s.status, s.body
	s.auth = append(s.auth, r.Header.Get("Authorization"))
	s.mu.Unlock()

	if status != 0 {
		http.Error(w, "unavailable", status)
		return
	}
	if body != "" {
		_, _ = io.WriteString(w, body)
		return
	}
	if err := json.NewEncoder(w).Encode(snap); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func TestNewProxyMetricsRecords(t *testing.T) {
	provider := sdkmetric.NewMeterProvider()
	defer func() { _ = provider.Shutdown(context.Background()) }()

	metrics, err := NewProxyMetrics(provider.Meter("test"))
	if err != nil {
		t.Fatalf("NewProxyMetrics: %v", err)
	}
	metrics.addActive(context.Background(), 1, "10.0.0.1", 8080)
	metrics.addActive(context.Background(), -1, "10.0.0.1", 8080)
	metrics.addError(context.Background(), "10.0.0.1", 8080)
	metrics.addTrip(context.Background(), "10.0.0.1", 8080)

	var nilMetrics *ProxyMetrics
	nilMetrics.addActive(context.Background(), 1, "10.0.0.1", 8080)
	nilMetrics.addError(context.Background(), "10.0.0.1", 8080)
	nilMetrics.addTrip(context.Background(), "10.0.0.1", 8080)
}

func TestEngineDefaultsAndSetters(t *testing.T) {
	engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", 0, 0, nil, true)
	if engine.syncEvery != 2*time.Second {
		t.Fatalf("syncEvery default = %v", engine.syncEvery)
	}
	if engine.dialTimeout != 3*time.Second {
		t.Fatalf("dialTimeout default = %v", engine.dialTimeout)
	}
	if !engine.proxyProtocol {
		t.Fatal("proxyProtocol flag was not stored")
	}

	engine.SetRegistryToken("  secret-token  ")
	if engine.registryToken != "secret-token" {
		t.Fatalf("registryToken = %q", engine.registryToken)
	}

	original := engine.httpClient
	engine.SetHTTPClient(nil)
	if engine.httpClient != original {
		t.Fatal("SetHTTPClient(nil) replaced the client")
	}
	custom := &http.Client{Timeout: time.Second}
	engine.SetHTTPClient(custom)
	if engine.httpClient != custom {
		t.Fatal("SetHTTPClient did not install the client")
	}

	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	engine.SetDataPlaneTLS(cfg, cfg)
	if engine.serverTLS != cfg || engine.clientTLS != cfg {
		t.Fatal("SetDataPlaneTLS did not store both configs")
	}
}

func TestFetchSnapshot(t *testing.T) {
	t.Run("valid snapshot and bearer token", func(t *testing.T) {
		srv := &snapshotServer{snap: model.Snapshot{Services: []model.ServiceRoute{{
			Account: "acct", ServiceName: "api", ExternalPort: 12345,
			Backends: []model.Backend{{TargetIP: "10.0.0.1", TargetPort: 8080}},
		}}}}
		ts := httptest.NewServer(srv)
		defer ts.Close()

		engine := NewEngine("127.0.0.1", ts.URL, time.Second, time.Second, nil, false)
		engine.SetRegistryToken("token-123")
		snap, err := engine.fetchSnapshot(context.Background())
		if err != nil {
			t.Fatalf("fetchSnapshot: %v", err)
		}
		if len(snap.Services) != 1 || snap.Services[0].ExternalPort != 12345 {
			t.Fatalf("snapshot = %+v", snap)
		}
		srv.mu.Lock()
		auths := append([]string(nil), srv.auth...)
		srv.mu.Unlock()
		if len(auths) == 0 || auths[0] != "Bearer token-123" {
			t.Fatalf("Authorization headers = %v", auths)
		}
	})

	t.Run("non-200 response", func(t *testing.T) {
		srv := &snapshotServer{status: http.StatusServiceUnavailable}
		ts := httptest.NewServer(srv)
		defer ts.Close()
		engine := NewEngine("127.0.0.1", ts.URL, time.Second, time.Second, nil, false)
		if _, err := engine.fetchSnapshot(context.Background()); err == nil {
			t.Fatal("expected an error for a 503 response")
		}
	})

	t.Run("malformed json", func(t *testing.T) {
		srv := &snapshotServer{body: "{not-json"}
		ts := httptest.NewServer(srv)
		defer ts.Close()
		engine := NewEngine("127.0.0.1", ts.URL, time.Second, time.Second, nil, false)
		if _, err := engine.fetchSnapshot(context.Background()); err == nil {
			t.Fatal("expected a decode error")
		}
	})

	t.Run("invalid registry url", func(t *testing.T) {
		engine := NewEngine("127.0.0.1", "http://bad host", time.Second, time.Second, nil, false)
		if _, err := engine.fetchSnapshot(context.Background()); err == nil {
			t.Fatal("expected a request construction error")
		}
	})

	t.Run("unreachable registry", func(t *testing.T) {
		engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", time.Second, 50*time.Millisecond, nil, false)
		if _, err := engine.fetchSnapshot(context.Background()); err == nil {
			t.Fatal("expected a dial error")
		}
	})
}

func TestSyncStateLifecycle(t *testing.T) {
	srv := &snapshotServer{}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	externalPort := int32(freeTCPPort(t))
	otherPort := int32(freeTCPPort(t))

	engine := NewEngine("127.0.0.1", ts.URL, time.Second, time.Second, nil, false)
	defer engine.closeAllListeners()

	b1 := model.Backend{TargetIP: "10.0.0.1", TargetPort: 8080}
	b2 := model.Backend{TargetIP: "10.0.0.2", TargetPort: 8081}
	srv.set(model.Snapshot{Services: []model.ServiceRoute{
		{Account: "acct", ServiceName: "api", ExternalPort: externalPort, Backends: []model.Backend{b1, b2}},
		// Non-positive external ports are ignored entirely.
		{Account: "acct", ServiceName: "ignored", ExternalPort: 0, Backends: []model.Backend{b1}},
	}})

	if err := engine.syncState(context.Background()); err != nil {
		t.Fatalf("initial syncState: %v", err)
	}
	li, ok := engine.listeners[externalPort]
	if !ok {
		t.Fatalf("listener for %d was not created", externalPort)
	}
	li.mu.RLock()
	backendCount := len(li.backends)
	li.mu.RUnlock()
	if backendCount != 2 {
		t.Fatalf("backends = %d, want 2", backendCount)
	}
	if _, ok := engine.listeners[otherPort]; ok {
		t.Fatal("unexpected listener for an unused port")
	}

	// Removing a backend drains it and deletes it because it has no connections.
	srv.set(model.Snapshot{Services: []model.ServiceRoute{
		{Account: "acct", ServiceName: "api", ExternalPort: externalPort, Backends: []model.Backend{b1}},
	}})
	if err := engine.syncState(context.Background()); err != nil {
		t.Fatalf("syncState remove backend: %v", err)
	}
	li.mu.RLock()
	removed := li.backends[backendMapKey(b2.TargetIP, b2.TargetPort)]
	li.mu.RUnlock()
	if removed != nil {
		t.Fatal("idle draining backend was not removed")
	}

	// A draining backend that reappears in the snapshot returns to active.
	draining := newBackend(b1.TargetIP, b1.TargetPort)
	draining.markDraining()
	draining.activeConns.Store(4)
	li.mu.Lock()
	li.backends[backendMapKey(b1.TargetIP, b1.TargetPort)] = draining
	li.mu.Unlock()

	srv.set(model.Snapshot{Services: []model.ServiceRoute{
		{Account: "acct", ServiceName: "api", ExternalPort: externalPort, Backends: []model.Backend{b1}},
	}})
	if err := engine.syncState(context.Background()); err != nil {
		t.Fatalf("syncState revive backend: %v", err)
	}
	if got := draining.stateValue(); got != stateActive {
		t.Fatalf("revived backend state = %v, want active", got)
	}

	// With no desired service the backend drains but stays until idle.
	srv.set(model.Snapshot{})
	if err := engine.syncState(context.Background()); err != nil {
		t.Fatalf("syncState drain: %v", err)
	}
	li.mu.RLock()
	_, kept := li.backends[backendMapKey(b1.TargetIP, b1.TargetPort)]
	li.mu.RUnlock()
	if !kept {
		t.Fatal("backend with active connections was removed while draining")
	}
	if got := draining.stateValue(); got != stateDraining {
		t.Fatalf("state = %v, want draining", got)
	}

	// Once idle the listener is closed and forgotten.
	draining.activeConns.Store(0)
	if err := engine.syncState(context.Background()); err != nil {
		t.Fatalf("syncState final removal: %v", err)
	}
	if _, ok := engine.listeners[externalPort]; ok {
		t.Fatal("empty listener was not removed")
	}
}

func TestSyncStateListenerBindFailure(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer occupied.Close()
	port := int32(occupied.Addr().(*net.TCPAddr).Port)

	srv := &snapshotServer{snap: model.Snapshot{Services: []model.ServiceRoute{
		{ServiceName: "api", ExternalPort: port, Backends: []model.Backend{{TargetIP: "10.0.0.1", TargetPort: 80}}},
	}}}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	engine := NewEngine("127.0.0.1", ts.URL, time.Second, time.Second, nil, false)
	if err := engine.syncState(context.Background()); err != nil {
		t.Fatalf("syncState: %v", err)
	}
	if len(engine.listeners) != 0 {
		t.Fatalf("listeners = %v, want none after a bind failure", engine.listeners)
	}
}

func TestRunSyncsAndShutsDown(t *testing.T) {
	srv := &snapshotServer{snap: model.Snapshot{Services: []model.ServiceRoute{{
		ServiceName:  "api",
		ExternalPort: int32(freeTCPPort(t)),
		Backends:     []model.Backend{{TargetIP: "10.0.0.1", TargetPort: 80}},
	}}}}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	engine := NewEngine("127.0.0.1", ts.URL, 20*time.Millisecond, time.Second, nil, false)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- engine.Run(ctx) }()

	time.Sleep(60 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
}

func TestRunSurvivesSyncErrors(t *testing.T) {
	engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", 10*time.Millisecond, 50*time.Millisecond, nil, false)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- engine.Run(ctx) }()

	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
}

func TestHandleConnWithoutBackend(t *testing.T) {
	engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", time.Second, time.Second, nil, false)
	li, err := engine.startListenerLocked(int32(freeTCPPort(t)))
	if err != nil {
		t.Fatalf("startListenerLocked: %v", err)
	}
	defer li.listener.Close()

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(li.externalPort))))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection without a backend was not closed")
	}
}

func TestHandleConnCircuitBreaker(t *testing.T) {
	deadLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadPort := int32(deadLis.Addr().(*net.TCPAddr).Port)
	_ = deadLis.Close()

	engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", time.Second, 100*time.Millisecond, nil, false)
	li, err := engine.startListenerLocked(int32(freeTCPPort(t)))
	if err != nil {
		t.Fatalf("startListenerLocked: %v", err)
	}
	defer li.listener.Close()

	b := newBackend("127.0.0.1", deadPort)
	li.mu.Lock()
	li.backends[backendMapKey(b.ip, b.port)] = b
	li.mu.Unlock()

	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(li.externalPort)))
	for i := 0; i < 3; i++ {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Read(make([]byte, 1))
		_ = conn.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b.stateValue() == stateUnhealthy {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("backend did not trip the circuit breaker after 3 failures")
}

func TestHandleConnWritesProxyProtocol(t *testing.T) {
	backendLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLis.Close()

	headerCh := make(chan string, 1)
	go func() {
		conn, err := backendLis.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			return
		}
		headerCh <- line
		_, _ = io.WriteString(conn, "ok")
	}()

	backendPort := int32(backendLis.Addr().(*net.TCPAddr).Port)
	engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", time.Second, time.Second, nil, true)
	li, err := engine.startListenerLocked(int32(freeTCPPort(t)))
	if err != nil {
		t.Fatalf("startListenerLocked: %v", err)
	}
	defer li.listener.Close()
	li.mu.Lock()
	li.backends[backendMapKey("127.0.0.1", backendPort)] = newBackend("127.0.0.1", backendPort)
	li.mu.Unlock()

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(li.externalPort))))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read response: %v", err)
	}
	if string(buf) != "ok" {
		t.Fatalf("response = %q", buf)
	}

	select {
	case header := <-headerCh:
		if len(header) < len("PROXY TCP4 ") || header[:len("PROXY TCP4 ")] != "PROXY TCP4 " {
			t.Fatalf("PROXY header = %q", header)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("backend did not receive a PROXY header")
	}
}

func TestHandleConnDrainingCleanup(t *testing.T) {
	backendLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLis.Close()
	go func() {
		for {
			conn, err := backendLis.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	backendPort := int32(backendLis.Addr().(*net.TCPAddr).Port)
	engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", time.Second, time.Second, nil, false)
	li, err := engine.startListenerLocked(int32(freeTCPPort(t)))
	if err != nil {
		t.Fatalf("startListenerLocked: %v", err)
	}
	defer li.listener.Close()
	b := newBackend("127.0.0.1", backendPort)
	li.mu.Lock()
	li.backends[backendMapKey(b.ip, b.port)] = b
	li.mu.Unlock()

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(li.externalPort))))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
		t.Fatalf("echo: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for b.activeConns.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if b.activeConns.Load() != 1 {
		t.Fatalf("activeConns = %d, want 1", b.activeConns.Load())
	}

	b.markDraining()
	b.markRemoveWhenIdle()
	_ = conn.Close()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		li.mu.RLock()
		_, stillThere := li.backends[backendMapKey(b.ip, b.port)]
		li.mu.RUnlock()
		if !stillThere {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("drained backend was not removed after its last connection closed")
}

func TestCloseAllListeners(t *testing.T) {
	engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", time.Second, time.Second, nil, false)
	li, err := engine.startListenerLocked(int32(freeTCPPort(t)))
	if err != nil {
		t.Fatalf("startListenerLocked: %v", err)
	}
	engine.mu.Lock()
	engine.listeners[li.externalPort] = li
	engine.mu.Unlock()

	engine.closeAllListeners()
	if len(engine.listeners) != 0 {
		t.Fatalf("listeners = %v, want none", engine.listeners)
	}
	if _, err := li.listener.Accept(); err == nil {
		t.Fatal("listener was not closed")
	}
}
