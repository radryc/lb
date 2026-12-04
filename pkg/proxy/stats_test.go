package proxy

import (
	"context"
	"crypto/tls"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rydzu/ainfra/lb/pkg/model"
)

func TestEngineSnapshotStatsAndControls(t *testing.T) {
	engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", time.Second, time.Second, nil, false)
	li := &listenerInstance{externalPort: 19443, backends: map[string]*backend{}}
	active := newBackend("10.0.0.1", 8080)
	active.activeConns.Store(3)
	unhealthy := newBackend("10.0.0.2", 8080)
	unhealthy.markUnhealthy()
	li.backends[backendMapKey(active.ip, active.port)] = active
	li.backends[backendMapKey(unhealthy.ip, unhealthy.port)] = unhealthy
	engine.listeners[19443] = li

	engine.recordDial(2 * time.Millisecond)
	engine.recordDial(10 * time.Millisecond)
	stats := engine.SnapshotStats()
	if len(stats.Routes) != 1 || stats.Routes[0].ExternalPort != 19443 {
		t.Fatalf("routes = %+v", stats.Routes)
	}
	if stats.Routes[0].Health != "degraded" {
		t.Fatalf("health = %q, want degraded", stats.Routes[0].Health)
	}
	if stats.ActiveConnections != 3 || stats.HealthyBackends != 1 || stats.TotalBackends != 2 {
		t.Fatalf("totals = %+v", stats)
	}
	if stats.P95DialMs <= 0 {
		t.Fatalf("p95 = %v, want > 0", stats.P95DialMs)
	}
	if len(stats.Routes[0].Backends) != 2 || stats.Routes[0].Backends[0].TargetIP != "10.0.0.1" {
		t.Fatalf("backends = %+v", stats.Routes[0].Backends)
	}

	if err := engine.DrainBackend(19443, "10.0.0.1", 8080); err != nil {
		t.Fatalf("DrainBackend: %v", err)
	}
	stats = engine.SnapshotStats()
	if got := stats.Routes[0].Backends[0]; got.State != "draining" || !got.OperatorDrained {
		t.Fatalf("drained backend = %+v", got)
	}
	if err := engine.RestoreBackend(19443, "10.0.0.1", 8080); err != nil {
		t.Fatalf("RestoreBackend: %v", err)
	}
	stats = engine.SnapshotStats()
	if got := stats.Routes[0].Backends[0]; got.State != "active" || got.OperatorDrained {
		t.Fatalf("restored backend = %+v", got)
	}

	if err := engine.DrainRoute(19443); err != nil {
		t.Fatalf("DrainRoute: %v", err)
	}
	stats = engine.SnapshotStats()
	if stats.Routes[0].Health != "down" {
		t.Fatalf("drained route health = %q", stats.Routes[0].Health)
	}
	if err := engine.RestoreRoute(19443); err != nil {
		t.Fatalf("RestoreRoute: %v", err)
	}
	if err := engine.DrainRoute(19999); err != ErrRouteNotFound {
		t.Fatalf("DrainRoute missing = %v", err)
	}
	if err := engine.DrainBackend(19443, "10.9.9.9", 1); err != ErrBackendNotFound {
		t.Fatalf("DrainBackend missing = %v", err)
	}
}

func TestOperatorDrainSurvivesSync(t *testing.T) {
	port := int32(freeTCPPort(t))
	registry := &snapshotServer{snap: model.Snapshot{Services: []model.ServiceRoute{{
		Account: "acct", ServiceName: "api", ExternalPort: port,
		Backends: []model.Backend{{TargetIP: "127.0.0.1", TargetPort: 8080}},
	}}}}
	ts := httptest.NewServer(registry)
	defer ts.Close()

	engine := NewEngine("127.0.0.1", ts.URL, time.Second, time.Second, nil, false)
	if err := engine.syncState(context.Background()); err != nil {
		t.Fatalf("syncState: %v", err)
	}
	li := engine.listeners[port]
	if li == nil {
		t.Fatal("listener was not created")
	}
	defer li.listener.Close()
	if err := engine.DrainBackend(port, "127.0.0.1", 8080); err != nil {
		t.Fatalf("DrainBackend: %v", err)
	}
	if err := engine.syncState(context.Background()); err != nil {
		t.Fatalf("syncState after drain: %v", err)
	}
	li.mu.RLock()
	b := li.backends[backendMapKey("127.0.0.1", 8080)]
	li.mu.RUnlock()
	if b == nil {
		t.Fatal("operator-drained backend disappeared after sync")
	}
	if !b.isOperatorDrained() || b.stateValue() != stateDraining {
		t.Fatalf("backend state = %v drained=%v", b.stateValue(), b.isOperatorDrained())
	}

	registry.set(model.Snapshot{})
	if err := engine.syncState(context.Background()); err != nil {
		t.Fatalf("syncState after removal: %v", err)
	}
	if _, ok := engine.listeners[port]; ok {
		t.Fatal("removed route listener still present")
	}
}

func TestRouteDrainAppliesToNewBackends(t *testing.T) {
	port := int32(freeTCPPort(t))
	registry := &snapshotServer{snap: model.Snapshot{Services: []model.ServiceRoute{{
		ExternalPort: port,
		Backends:     []model.Backend{{TargetIP: "127.0.0.1", TargetPort: 8080}},
	}}}}
	ts := httptest.NewServer(registry)
	defer ts.Close()

	engine := NewEngine("127.0.0.1", ts.URL, time.Second, time.Second, nil, false)
	if err := engine.syncState(context.Background()); err != nil {
		t.Fatalf("syncState: %v", err)
	}
	li := engine.listeners[port]
	if li == nil {
		t.Fatal("listener was not created")
	}
	defer li.listener.Close()
	if err := engine.DrainRoute(port); err != nil {
		t.Fatalf("DrainRoute: %v", err)
	}

	registry.set(model.Snapshot{Services: []model.ServiceRoute{{
		ExternalPort: port,
		Backends: []model.Backend{
			{TargetIP: "127.0.0.1", TargetPort: 8080},
			{TargetIP: "127.0.0.1", TargetPort: 8081},
		},
	}}})
	if err := engine.syncState(context.Background()); err != nil {
		t.Fatalf("syncState with new backend: %v", err)
	}
	li.mu.RLock()
	added := li.backends[backendMapKey("127.0.0.1", 8081)]
	li.mu.RUnlock()
	if added == nil {
		t.Fatal("new backend was not added")
	}
	if !added.isOperatorDrained() || added.stateValue() != stateDraining {
		t.Fatalf("new backend state = %v drained=%v", added.stateValue(), added.isOperatorDrained())
	}
}

func TestSetDrainRecordsIsAuthoritative(t *testing.T) {
	engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", time.Second, time.Second, nil, false)
	li := &listenerInstance{externalPort: 19443, account: "acct", serviceName: "api", backends: map[string]*backend{}}
	b := newBackend("10.0.0.1", 8080)
	li.backends[backendMapKey(b.ip, b.port)] = b
	engine.listeners[19443] = li

	engine.SetDrainRecords([]model.DrainRecord{{
		Scope: model.DrainScopeRoute, Account: "acct", Service: "api", ExternalPort: 19443,
	}})
	stats := engine.SnapshotStats()
	if len(stats.Routes) != 1 || stats.Routes[0].Health != "draining" {
		t.Fatalf("drained route = %+v", stats.Routes)
	}
	engine.SetDrainRecords(nil)
	stats = engine.SnapshotStats()
	if len(stats.Routes) != 1 || stats.Routes[0].Health != "healthy" {
		t.Fatalf("restored route = %+v", stats.Routes)
	}
}

func TestExpiredDrainRecordDoesNotDrain(t *testing.T) {
	engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", time.Second, time.Second, nil, false)
	li := &listenerInstance{externalPort: 19444, account: "acct", serviceName: "api", backends: map[string]*backend{}}
	b := newBackend("10.0.0.2", 8080)
	li.backends[backendMapKey(b.ip, b.port)] = b
	engine.listeners[19444] = li

	past := time.Now().Add(-time.Minute).UTC()
	engine.SetDrainRecords([]model.DrainRecord{{
		Scope: model.DrainScopeRoute, Account: "acct", Service: "api", ExternalPort: 19444, ExpiresAt: &past,
	}})
	stats := engine.SnapshotStats()
	if len(stats.Routes) != 1 || stats.Routes[0].Health != "healthy" {
		t.Fatalf("expired route drain = %+v", stats.Routes)
	}
	if b.isOperatorDrained() {
		t.Fatal("expired record left the backend operator-drained")
	}
}

func TestDrainRecordsApplyToNewBackends(t *testing.T) {
	engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", time.Second, time.Second, nil, false)
	engine.SetDrainRecords([]model.DrainRecord{
		{Scope: model.DrainScopeBackend, Account: "acct", Service: "api", ExternalPort: 19445, BackendIP: "10.0.0.9", BackendPort: 8443},
	})
	li := &listenerInstance{externalPort: 19445, account: "acct", serviceName: "api", backends: map[string]*backend{}}
	drained := newBackend("10.0.0.9", 8443)
	healthy := newBackend("10.0.0.10", 8443)
	li.backends[backendMapKey(drained.ip, drained.port)] = drained
	li.backends[backendMapKey(healthy.ip, healthy.port)] = healthy
	engine.listeners[19445] = li

	engine.applyDrainRecords()
	if !drained.isOperatorDrained() {
		t.Fatal("new backend with a durable record was not drained")
	}
	if healthy.isOperatorDrained() {
		t.Fatal("unrelated backend was drained")
	}
}

func TestSnapshotStatsReportsDataPlaneTLS(t *testing.T) {
	engine := NewEngine("127.0.0.1", "http://127.0.0.1:1", time.Second, time.Second, nil, false)
	li := &listenerInstance{externalPort: 19446, backends: map[string]*backend{}}
	engine.listeners[19446] = li
	engine.SetDataPlaneTLS(&tls.Config{}, &tls.Config{})
	stats := engine.SnapshotStats()
	if len(stats.Routes) != 1 || !stats.Routes[0].TLS {
		t.Fatalf("routes = %+v", stats.Routes)
	}
}
