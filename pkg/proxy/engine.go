package proxy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rydzu/ainfra/lb/pkg/model"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

type ProxyMetrics struct {
	activeConnections   metric.Int64UpDownCounter
	connectionErrors    metric.Int64Counter
	circuitBreakerTrips metric.Int64Counter
	operatorDrains      metric.Int64Counter
	operatorRestores    metric.Int64Counter
}

func NewProxyMetrics(meter metric.Meter) (*ProxyMetrics, error) {
	active, err := meter.Int64UpDownCounter("lb.proxy.active_connections")
	if err != nil {
		return nil, err
	}
	errs, err := meter.Int64Counter("lb.proxy.connection_errors.total")
	if err != nil {
		return nil, err
	}
	trips, err := meter.Int64Counter("lb.proxy.circuit_breaker_trips.total")
	if err != nil {
		return nil, err
	}
	drains, err := meter.Int64Counter("lb.operator.drain.total")
	if err != nil {
		return nil, err
	}
	restores, err := meter.Int64Counter("lb.operator.restore.total")
	if err != nil {
		return nil, err
	}
	return &ProxyMetrics{
		activeConnections:   active,
		connectionErrors:    errs,
		circuitBreakerTrips: trips,
		operatorDrains:      drains,
		operatorRestores:    restores,
	}, nil
}

func (m *ProxyMetrics) attrs(backendIP string, externalPort int32) metric.AddOption {
	return metric.WithAttributes(attribute.String("backend_ip", backendIP), attribute.Int("external_port", int(externalPort)))
}

func (m *ProxyMetrics) addActive(ctx context.Context, delta int64, backendIP string, externalPort int32) {
	if m == nil {
		return
	}
	m.activeConnections.Add(ctx, delta, m.attrs(backendIP, externalPort))
}

func (m *ProxyMetrics) addError(ctx context.Context, backendIP string, externalPort int32) {
	if m == nil {
		return
	}
	m.connectionErrors.Add(ctx, 1, m.attrs(backendIP, externalPort))
}

func (m *ProxyMetrics) addTrip(ctx context.Context, backendIP string, externalPort int32) {
	if m == nil {
		return
	}
	m.circuitBreakerTrips.Add(ctx, 1, m.attrs(backendIP, externalPort))
}

func (m *ProxyMetrics) operatorAttrs(kind, externalPort, backend string) metric.AddOption {
	return metric.WithAttributes(
		attribute.String("kind", kind),
		attribute.String("external_port", externalPort),
		attribute.String("backend", backend),
	)
}

func (m *ProxyMetrics) addOperatorDrain(ctx context.Context, kind, externalPort, backend string) {
	if m == nil {
		return
	}
	m.operatorDrains.Add(ctx, 1, m.operatorAttrs(kind, externalPort, backend))
}

func (m *ProxyMetrics) addOperatorRestore(ctx context.Context, kind, externalPort, backend string) {
	if m == nil {
		return
	}
	m.operatorRestores.Add(ctx, 1, m.operatorAttrs(kind, externalPort, backend))
}

type listenerInstance struct {
	externalPort int32
	account      string
	serviceName  string
	listener     net.Listener
	// clientTLS dials backends over TLS when non-nil. It is captured when the
	// listener is created so a config change requires a listener restart.
	clientTLS *tls.Config

	mu              sync.RWMutex
	backends        map[string]*backend
	rr              atomic.Uint64
	operatorDrained atomic.Bool
}

type Engine struct {
	bindAddress   string
	registryURL   string
	registryToken string
	syncEvery     time.Duration
	dialTimeout   time.Duration
	httpClient    *http.Client
	metrics       *ProxyMetrics
	proxyProtocol bool
	serverTLS     *tls.Config
	clientTLS     *tls.Config

	mu        sync.RWMutex
	listeners map[int32]*listenerInstance

	latencyMu      sync.Mutex
	latencySamples [256]float64
	latencyCount   int
	latencyNext    int

	drainMu            sync.RWMutex
	drainRecords       []model.DrainRecord
	drainAuthoritative bool
}

// SetRegistryToken configures an optional bearer token for polling the registry HTTP API.
func (e *Engine) SetRegistryToken(token string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.registryToken = strings.TrimSpace(token)
}

// SetDataPlaneTLS enables TLS (or mTLS) on the proxied TCP data plane.
// serverTLS wraps every external listener and clientTLS is used to dial
// backends. Passing nil for both leaves the data plane in plaintext, which is
// only appropriate when STRATA_TLS_MODE=off.
func (e *Engine) SetDataPlaneTLS(serverTLS, clientTLS *tls.Config) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.serverTLS = serverTLS
	e.clientTLS = clientTLS
}

// SetHTTPClient overrides the HTTP client used to poll the registry.
func (e *Engine) SetHTTPClient(client *http.Client) {
	if client == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.httpClient = client
}

func NewEngine(bindAddress, registryURL string, syncEvery, dialTimeout time.Duration, metrics *ProxyMetrics, proxyProtocol bool) *Engine {
	if syncEvery <= 0 {
		syncEvery = 2 * time.Second
	}
	if dialTimeout <= 0 {
		dialTimeout = 3 * time.Second
	}
	return &Engine{
		bindAddress:   bindAddress,
		registryURL:   registryURL,
		syncEvery:     syncEvery,
		dialTimeout:   dialTimeout,
		httpClient:    &http.Client{Timeout: 5 * time.Second},
		metrics:       metrics,
		proxyProtocol: proxyProtocol,
		listeners:     make(map[int32]*listenerInstance),
	}
}

func (e *Engine) Run(ctx context.Context) error {
	if err := e.syncState(ctx); err != nil {
		log.Printf("initial sync failed: %v", err)
	}

	ticker := time.NewTicker(e.syncEvery)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			e.closeAllListeners()
			return nil
		case <-ticker.C:
			if err := e.syncState(ctx); err != nil {
				log.Printf("sync failed: %v", err)
			}
		}
	}
}

func (e *Engine) syncState(ctx context.Context) error {
	snapshot, err := e.fetchSnapshot(ctx)
	if err != nil {
		return err
	}

	desired := make(map[int32]map[string]model.Backend)
	routeMeta := make(map[int32]model.ServiceRoute)
	for _, svc := range snapshot.Services {
		if svc.ExternalPort <= 0 {
			continue
		}
		routeMeta[svc.ExternalPort] = svc
		if _, ok := desired[svc.ExternalPort]; !ok {
			desired[svc.ExternalPort] = make(map[string]model.Backend)
		}
		for _, b := range svc.Backends {
			k := backendMapKey(b.TargetIP, b.TargetPort)
			desired[svc.ExternalPort][k] = b
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	for port := range desired {
		if _, ok := e.listeners[port]; !ok {
			li, err := e.startListenerLocked(port)
			if err != nil {
				log.Printf("listen on external port %d failed: %v", port, err)
				continue
			}
			e.listeners[port] = li
		}
		if meta, ok := routeMeta[port]; ok {
			e.listeners[port].account = meta.Account
			e.listeners[port].serviceName = meta.ServiceName
		}
	}

	for port, li := range e.listeners {
		d, ok := desired[port]
		if !ok {
			li.mu.Lock()
			for k, b := range li.backends {
				b.markDraining()
				b.markRemoveWhenIdle()
				if b.activeConns.Load() == 0 {
					delete(li.backends, k)
				}
			}
			empty := len(li.backends) == 0
			li.mu.Unlock()
			if empty {
				_ = li.listener.Close()
				delete(e.listeners, port)
			}
			continue
		}

		li.mu.Lock()
		for k, b := range li.backends {
			if _, keep := d[k]; !keep {
				b.markDraining()
				b.markRemoveWhenIdle()
				if b.activeConns.Load() == 0 {
					delete(li.backends, k)
				}
			}
		}
		routeDrained, routeAuthoritative := e.routeDrain(li.account, li.serviceName, port)
		applyRouteDrain := routeAuthoritative && routeDrained
		if applyRouteDrain {
			li.operatorDrained.Store(true)
		} else if routeAuthoritative {
			li.operatorDrained.Store(false)
		}
		for k, target := range d {
			backendDrained, backendAuthoritative := e.backendDrain(li.account, li.serviceName, target.TargetIP, target.TargetPort)
			drained := applyRouteDrain || (backendAuthoritative && backendDrained)
			if existing, found := li.backends[k]; found {
				if drained {
					existing.setOperatorDrained(true)
					continue
				}
				if existing.isOperatorDrained() && (routeAuthoritative || backendAuthoritative) {
					existing.setOperatorDrained(false)
					continue
				}
				if !routeAuthoritative && !backendAuthoritative && existing.isOperatorDrained() {
					existing.markDraining()
					continue
				}
				if s := existing.stateValue(); s == stateDraining || s == stateUnhealthy {
					existing.markActive()
				}
				continue
			}
			next := newBackend(target.TargetIP, target.TargetPort)
			if drained || (!routeAuthoritative && !backendAuthoritative && li.operatorDrained.Load()) {
				next.setOperatorDrained(true)
			}
			li.backends[k] = next
		}
		li.mu.Unlock()
	}

	return nil
}

func (e *Engine) startListenerLocked(port int32) (*listenerInstance, error) {
	addr := net.JoinHostPort(e.bindAddress, strconv.Itoa(int(port)))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	li := &listenerInstance{
		externalPort: port,
		listener:     ln,
		clientTLS:    e.clientTLS,
		backends:     make(map[string]*backend),
	}
	if e.serverTLS != nil {
		// Handshakes happen lazily on the first Read, so a client that speaks
		// plaintext is rejected inside handleConn.
		li.listener = tls.NewListener(ln, e.serverTLS)
	}
	go e.acceptLoop(li)
	return li, nil
}

func (e *Engine) acceptLoop(li *listenerInstance) {
	for {
		conn, err := li.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Temporary() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return
		}
		go e.handleConn(li, conn)
	}
}

func (e *Engine) handleConn(li *listenerInstance, clientConn net.Conn) {
	defer clientConn.Close()

	b := li.pickBackend()
	if b == nil {
		return
	}

	b.activeConns.Add(1)
	e.metrics.addActive(context.Background(), 1, b.ip, li.externalPort)
	defer func() {
		remaining := b.activeConns.Add(-1)
		e.metrics.addActive(context.Background(), -1, b.ip, li.externalPort)
		if b.stateValue() == stateDraining && remaining == 0 && b.shouldRemoveWhenIdle() {
			li.mu.Lock()
			if current, ok := li.backends[backendMapKey(b.ip, b.port)]; ok && current == b && b.activeConns.Load() == 0 {
				delete(li.backends, backendMapKey(b.ip, b.port))
			}
			li.mu.Unlock()
		}
	}()

	backendConn, err := e.dialBackend(li, b)
	if err != nil {
		e.metrics.addError(context.Background(), b.ip, li.externalPort)
		if b.consecFailure.Add(1) >= 3 {
			if b.markUnhealthy() {
				e.metrics.addTrip(context.Background(), b.ip, li.externalPort)
			}
		}
		return
	}
	defer backendConn.Close()

	b.consecFailure.Store(0)

	if e.proxyProtocol {
		if err := writeProxyProtocolV1(backendConn, clientConn); err != nil {
			e.metrics.addError(context.Background(), b.ip, li.externalPort)
			return
		}
	}

	proxyBidirectional(clientConn, backendConn)
}

// dialBackend connects to a backend, using TLS when the listener was
// configured for the TLS data plane.
func (e *Engine) dialBackend(li *listenerInstance, b *backend) (net.Conn, error) {
	start := time.Now()
	defer func() { e.recordDial(time.Since(start)) }()
	if li.clientTLS == nil {
		return net.DialTimeout("tcp", b.addr(), e.dialTimeout)
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: e.dialTimeout},
		Config:    li.clientTLS,
	}
	ctx, cancel := context.WithTimeout(context.Background(), e.dialTimeout)
	defer cancel()
	return dialer.DialContext(ctx, "tcp", b.addr())
}

const defaultProxyIdleTimeout = 5 * time.Minute

func proxyBidirectional(clientConn, backendConn net.Conn) {
	proxyBidirectionalWithTimeout(clientConn, backendConn, defaultProxyIdleTimeout)
}

// closeWriter is implemented by both *net.TCPConn and *tls.Conn, so the proxy
// still half-closes correctly once the data plane is encrypted.
type closeWriter interface {
	CloseWrite() error
}

func proxyBidirectionalWithTimeout(clientConn, backendConn net.Conn, idleTimeout time.Duration) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = copyWithIdleDeadline(backendConn, clientConn, idleTimeout)
		if cw, ok := backendConn.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = copyWithIdleDeadline(clientConn, backendConn, idleTimeout)
		if cw, ok := clientConn.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func copyWithIdleDeadline(dst, src net.Conn, timeout time.Duration) (int64, error) {
	if timeout <= 0 {
		return io.Copy(dst, src)
	}
	buf := make([]byte, 32*1024)
	var written int64
	for {
		_ = src.SetReadDeadline(time.Now().Add(timeout))
		nr, rerr := src.Read(buf)
		if nr > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(timeout))
			nw, werr := dst.Write(buf[:nr])
			if nw > 0 {
				written += int64(nw)
			}
			if werr != nil {
				return written, werr
			}
			if nw != nr {
				return written, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return written, nil
			}
			return written, rerr
		}
	}
}

func (li *listenerInstance) pickBackend() *backend {
	li.mu.RLock()
	defer li.mu.RUnlock()

	if len(li.backends) == 0 {
		return nil
	}

	eligible := make([]*backend, 0, len(li.backends))
	for _, b := range li.backends {
		if b.stateValue() == stateActive {
			eligible = append(eligible, b)
		}
	}
	if len(eligible) == 0 {
		return nil
	}

	n := li.rr.Add(1)
	idx := int(n % uint64(len(eligible)))
	return eligible[idx]
}

func (e *Engine) fetchSnapshot(ctx context.Context) (model.Snapshot, error) {
	var snapshot model.Snapshot
	url := fmt.Sprintf("%s/services", e.registryURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return snapshot, err
	}
	e.mu.RLock()
	token := e.registryToken
	client := e.httpClient
	e.mu.RUnlock()
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return snapshot, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return snapshot, fmt.Errorf("registry returned %s", resp.Status)
	}
	if err := json.NewDecoder(resp.Body).Decode(&snapshot); err != nil {
		return snapshot, err
	}
	return snapshot, nil
}

func backendMapKey(ip string, port int32) string {
	return ip + ":" + strconv.Itoa(int(port))
}

func (e *Engine) closeAllListeners() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for port, li := range e.listeners {
		_ = li.listener.Close()
		delete(e.listeners, port)
	}
}
