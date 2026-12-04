package main

import (
	"bytes"
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rydzu/ainfra/lb/pkg/drains"
	"github.com/rydzu/ainfra/lb/pkg/model"
	"github.com/rydzu/ainfra/lb/pkg/registry"
)

type testStats struct {
	drains   []int32
	restores []int32
	bdrains  []string
}

func (s *testStats) SnapshotStats() model.EdgeStats {
	return model.EdgeStats{
		Routes: []model.RouteStats{{
			ExternalPort: 19443, ActiveConnections: 3, Health: "healthy",
			Backends: []model.BackendStats{{TargetIP: "10.0.0.11", TargetPort: 8443, State: "active", ActiveConnections: 3}},
		}},
		ActiveConnections: 3, HealthyBackends: 1, TotalBackends: 1, P95DialMs: 1.8,
	}
}
func (s *testStats) DrainRoute(port int32) error {
	s.drains = append(s.drains, port)
	return nil
}
func (s *testStats) RestoreRoute(port int32) error {
	s.restores = append(s.restores, port)
	return nil
}
func (s *testStats) DrainBackend(port int32, ip string, backendPort int32) error {
	s.bdrains = append(s.bdrains, ip)
	return nil
}
func (s *testStats) RestoreBackend(port int32, ip string, backendPort int32) error { return nil }

func testServer(t *testing.T, stats *testStats) *httptest.Server {
	t.Helper()
	state := registry.NewState(30000, 32767)
	if err := state.Seed("acct", "checkout-api", "tcp", "", 19443, "10.0.0.11", 8443); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	srv := httptest.NewServer(registry.HTTPServicesHandlerWithStats(state, "", stats))
	t.Cleanup(srv.Close)
	return srv
}

func TestStatusOutput(t *testing.T) {
	stats := &testStats{}
	srv := testServer(t, stats)
	var out bytes.Buffer
	if err := run([]string{"--registry-url", srv.URL, "status"}, &out, &bytes.Buffer{}); err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, want := range []string{"routes: 1", "checkout-api", "HEALTH", "healthy"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("status output missing %q:\n%s", want, out.String())
		}
	}
}

func TestDrainCommands(t *testing.T) {
	stats := &testStats{}
	srv := testServer(t, stats)
	var out bytes.Buffer
	if err := run([]string{"--registry-url", srv.URL, "routes", "drain", "19443"}, &out, &bytes.Buffer{}); err != nil {
		t.Fatalf("routes drain: %v", err)
	}
	if len(stats.drains) != 1 || stats.drains[0] != 19443 {
		t.Fatalf("drains = %v", stats.drains)
	}
	if err := run([]string{"--registry-url", srv.URL, "backends", "drain", "19443", "10.0.0.11:8443"}, &out, &bytes.Buffer{}); err != nil {
		t.Fatalf("backends drain: %v", err)
	}
	if len(stats.bdrains) != 1 || stats.bdrains[0] != "10.0.0.11" {
		t.Fatalf("backend drains = %v", stats.bdrains)
	}
}

func TestUsageErrors(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run(nil, &out, &errOut); err == nil {
		t.Fatal("expected missing command error")
	}
	if err := run([]string{"routes", "drain"}, &out, &errOut); err == nil {
		t.Fatal("expected missing port error")
	}
}

func TestDrainsCommands(t *testing.T) {
	stats := &testStats{}
	state := registry.NewState(30000, 32767)
	if err := state.Seed("acct", "checkout-api", "tcp", "", 19443, "10.0.0.11", 8443); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	store := drains.NewMemoryStore()
	srv := httptest.NewServer(registry.HTTPServicesHandlerWithOptions(state, registry.HandlerOptions{Stats: stats, Drains: store}))
	t.Cleanup(srv.Close)

	var out bytes.Buffer
	if err := run([]string{"--registry-url", srv.URL, "drains", "list"}, &out, &bytes.Buffer{}); err != nil {
		t.Fatalf("drains list: %v", err)
	}
	if !strings.Contains(out.String(), "no active operator drains") {
		t.Fatalf("empty drains output = %s", out.String())
	}

	if err := run([]string{"--registry-url", srv.URL, "--reason", "test", "--ttl", "2h", "routes", "drain", "19443"}, &out, &bytes.Buffer{}); err != nil {
		t.Fatalf("routes drain: %v", err)
	}
	records, err := store.List(context.Background())
	if err != nil || len(records) != 1 {
		t.Fatalf("stored records = %+v err=%v", records, err)
	}
	if records[0].Reason != "test" || records[0].ExpiresAt == nil {
		t.Fatalf("stored record = %+v", records[0])
	}

	out.Reset()
	if err := run([]string{"--registry-url", srv.URL, "drains", "list"}, &out, &bytes.Buffer{}); err != nil {
		t.Fatalf("drains list: %v", err)
	}
	if !strings.Contains(out.String(), records[0].ID) {
		t.Fatalf("drains list output = %s", out.String())
	}

	if err := run([]string{"--registry-url", srv.URL, "drains", "clear", records[0].ID}, &out, &bytes.Buffer{}); err != nil {
		t.Fatalf("drains clear: %v", err)
	}
	records, _ = store.List(context.Background())
	if len(records) != 0 {
		t.Fatalf("records after clear = %+v", records)
	}
}
