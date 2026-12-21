package registry

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rydzu/ainfra/lb/pkg/drains"
	"github.com/rydzu/ainfra/lb/pkg/model"
	"github.com/rydzu/ainfra/lb/pkg/proxy"
)

type fakeStats struct {
	stats    model.EdgeStats
	drain    []int32
	restore  []int32
	bdrain   []string
	brestore []string
}

func (f *fakeStats) SnapshotStats() model.EdgeStats { return f.stats }
func (f *fakeStats) DrainRoute(port int32) error {
	if port != 19443 {
		return proxy.ErrRouteNotFound
	}
	f.drain = append(f.drain, port)
	return nil
}
func (f *fakeStats) RestoreRoute(port int32) error {
	if port != 19443 {
		return proxy.ErrRouteNotFound
	}
	f.restore = append(f.restore, port)
	return nil
}
func (f *fakeStats) DrainBackend(port int32, ip string, backendPort int32) error {
	if port != 19443 || ip != "10.0.0.11" || backendPort != 8443 {
		return proxy.ErrBackendNotFound
	}
	f.bdrain = append(f.bdrain, ip+":"+strconv.Itoa(int(backendPort)))
	return nil
}
func (f *fakeStats) RestoreBackend(port int32, ip string, backendPort int32) error {
	if port != 19443 || ip != "10.0.0.11" || backendPort != 8443 {
		return proxy.ErrBackendNotFound
	}
	f.brestore = append(f.brestore, ip+":"+strconv.Itoa(int(backendPort)))
	return nil
}

func seededState(t *testing.T) *State {
	t.Helper()
	state := NewState(30000, 32767)
	if err := state.Seed("acct", "checkout-api", "tcp", "Checkout", 19443, "10.0.0.11", 8443); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	return state
}

func statsForRoute() model.EdgeStats {
	return model.EdgeStats{
		Routes: []model.RouteStats{{
			ExternalPort:      19443,
			ActiveConnections: 7,
			Health:            "healthy",
			Backends: []model.BackendStats{{
				TargetIP: "10.0.0.11", TargetPort: 8443, State: "active", ActiveConnections: 7,
			}},
		}},
		ActiveConnections: 7,
		HealthyBackends:   1,
		TotalBackends:     1,
		P95DialMs:         2.4,
	}
}

func TestOverviewMergesRegistryAndStats(t *testing.T) {
	fake := &fakeStats{stats: statsForRoute()}
	handler := HTTPServicesHandlerWithStats(seededState(t), "", fake)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview = %d %s", rec.Code, rec.Body.String())
	}
	var overview model.OverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &overview); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if len(overview.Routes) != 1 || overview.Routes[0].ServiceName != "checkout-api" {
		t.Fatalf("routes = %+v", overview.Routes)
	}
	if overview.Routes[0].Health != "healthy" || overview.Routes[0].ActiveConnections != 7 {
		t.Fatalf("route = %+v", overview.Routes[0])
	}
	if len(overview.Routes[0].Backends) != 1 || overview.Routes[0].Backends[0].State != "active" {
		t.Fatalf("backends = %+v", overview.Routes[0].Backends)
	}
	if overview.P95DialMs != 2.4 {
		t.Fatalf("p95 = %v", overview.P95DialMs)
	}
}

func TestRouteAndControlEndpoints(t *testing.T) {
	fake := &fakeStats{stats: statsForRoute()}
	handler := HTTPServicesHandlerWithStats(seededState(t), "", fake)

	for _, tc := range []struct {
		method string
		path   string
		code   int
	}{
		{http.MethodGet, "/api/routes", http.StatusOK},
		{http.MethodGet, "/api/routes/19443", http.StatusOK},
		{http.MethodGet, "/api/routes/19999", http.StatusNotFound},
		{http.MethodPost, "/api/routes/19443/drain", http.StatusOK},
		{http.MethodPost, "/api/routes/19443/restore", http.StatusOK},
		{http.MethodPost, "/api/routes/19443/backends/10.0.0.11/8443/drain", http.StatusOK},
		{http.MethodPost, "/api/routes/19443/backends/10.0.0.11/8443/restore", http.StatusOK},
		{http.MethodPost, "/api/routes/19999/drain", http.StatusNotFound},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.code {
			t.Fatalf("%s %s = %d %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
	if len(fake.drain) != 1 || fake.drain[0] != 19443 {
		t.Fatalf("drain calls = %v", fake.drain)
	}
	if len(fake.bdrain) != 1 {
		t.Fatalf("backend drain calls = %v", fake.bdrain)
	}
}

func TestOverviewIncludesVPNHostnamesWhenEnabled(t *testing.T) {
	fake := &fakeStats{stats: statsForRoute()}
	handler := HTTPServicesHandlerWithOptions(seededState(t), HandlerOptions{
		Stats:        fake,
		VPNDNSSuffix: ".LB.strata.local.",
	})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview = %d %s", rec.Code, rec.Body.String())
	}
	var overview model.OverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &overview); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if !overview.VPNEnabled || overview.VPNDNSSuffix != "lb.strata.local" {
		t.Fatalf("vpn fields = enabled:%v suffix:%q", overview.VPNEnabled, overview.VPNDNSSuffix)
	}
	if len(overview.Routes) != 1 {
		t.Fatalf("routes = %+v", overview.Routes)
	}
	got := overview.Routes[0].VPNHostnames
	want := []string{"19443.lb.strata.local", "checkout-api.lb.strata.local"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("vpn_hostnames = %v, want %v", got, want)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/routes/19443", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/routes/19443 = %d %s", rec.Code, rec.Body.String())
	}
	var route model.RouteStatsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &route); err != nil {
		t.Fatalf("decode route: %v", err)
	}
	if len(route.VPNHostnames) != 2 || route.VPNHostnames[0] != want[0] {
		t.Fatalf("route vpn_hostnames = %v", route.VPNHostnames)
	}
}

func TestOverviewOmitsVPNHostnamesWhenDisabled(t *testing.T) {
	fake := &fakeStats{stats: statsForRoute()}
	handler := HTTPServicesHandlerWithOptions(seededState(t), HandlerOptions{Stats: fake})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview = %d", rec.Code)
	}
	var overview model.OverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &overview); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if overview.VPNEnabled || overview.VPNDNSSuffix != "" {
		t.Fatalf("vpn fields = enabled:%v suffix:%q", overview.VPNEnabled, overview.VPNDNSSuffix)
	}
	if len(overview.Routes) != 1 || len(overview.Routes[0].VPNHostnames) != 0 {
		t.Fatalf("route vpn_hostnames = %+v", overview.Routes)
	}
}

func TestVPNHostnamesSkipInvalidServiceLabels(t *testing.T) {
	got := vpnHostnamesForRoute(8080, "Bad_Name", "lb.strata.local")
	if len(got) != 1 || got[0] != "8080.lb.strata.local" {
		t.Fatalf("vpn hostnames = %v", got)
	}
	if got := vpnHostnamesForRoute(8080, "", ""); got != nil {
		t.Fatalf("empty suffix hostnames = %v", got)
	}
}

func TestRegistryOnlyOverviewIsUnknown(t *testing.T) {
	handler := HTTPServicesHandler(seededState(t))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("overview = %d", rec.Code)
	}
	var overview model.OverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &overview); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(overview.Routes) != 1 || overview.Routes[0].Health != "unknown" {
		t.Fatalf("route = %+v", overview.Routes)
	}
	if len(overview.Routes[0].Backends) != 1 || overview.Routes[0].Backends[0].State != "unknown" {
		t.Fatalf("backends = %+v", overview.Routes[0].Backends)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/routes/19443/drain", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("registry-only drain = %d, want 503", rec.Code)
	}
}

func TestPublicUIShellStillProtectsData(t *testing.T) {
	fake := &fakeStats{stats: statsForRoute()}
	handler := HTTPServicesHandlerWithOptions(seededState(t), HandlerOptions{AuthToken: "secret", Stats: fake, PublicUI: true})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("public UI = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "lbKpiRoutes") {
		t.Fatal("public UI is missing the operations shell")
	}

	for _, path := range []string{"/api/overview", "/services"} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without token = %d, want 401", path, rec.Code)
		}
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer secret")
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s with token = %d", path, rec.Code)
		}
	}
}

func TestPostUnknownAPIPathIsJSON404(t *testing.T) {
	handler := HTTPServicesHandler(seededState(t))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/nope", bytes.NewBufferString("")))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST /api/nope = %d", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("content-type = %q", rec.Header().Get("Content-Type"))
	}
}

func TestDrainControlPersistsRecords(t *testing.T) {
	fake := &fakeStats{stats: statsForRoute()}
	store := drains.NewMemoryStore()
	handler := HTTPServicesHandlerWithOptions(seededState(t), HandlerOptions{
		Stats: fake, Drains: store, DrainTTL: 24 * time.Hour,
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/routes/19443/drain", strings.NewReader(`{"reason":"maintenance","ttl":"2h"}`))
	req.Header.Set("Content-Type", "application/json")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("route drain = %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"persisted":true`) {
		t.Fatalf("drain response not persisted: %s", rec.Body.String())
	}
	records, err := store.List(context.Background())
	if err != nil {
		t.Fatalf("store.List: %v", err)
	}
	if len(records) != 1 || records[0].Scope != model.DrainScopeRoute || records[0].Reason != "maintenance" {
		t.Fatalf("records = %+v", records)
	}
	if records[0].ExpiresAt == nil {
		t.Fatal("drain record has no expiry")
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/routes/19443/backends/10.0.0.11/8443/drain", strings.NewReader(`{"reason":"node"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("backend drain = %d %s", rec.Code, rec.Body.String())
	}
	records, _ = store.List(context.Background())
	if len(records) != 2 {
		t.Fatalf("records after backend drain = %+v", records)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/drains", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"persisted":true`) {
		t.Fatalf("list drains = %d %s", rec.Code, rec.Body.String())
	}

	// Deleting the route record restores the route.
	routeID := drains.RouteID("acct", "checkout-api")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/drains/"+routeID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete drain = %d %s", rec.Code, rec.Body.String())
	}
}

func TestPersistDrainNormalizesEmptyAccount(t *testing.T) {
	store := drains.NewMemoryStore()
	srv := &Server{drains: store}
	ctx := context.Background()
	record := model.DrainRecord{Scope: model.DrainScopeRoute, Service: "api", ExternalPort: 443}
	if _, err := srv.persistDrain(ctx, "drain", record); err != nil {
		t.Fatalf("drain: %v", err)
	}
	records, _ := store.List(ctx)
	if len(records) != 1 || records[0].Account != "default" {
		t.Fatalf("records = %+v", records)
	}
	if _, err := srv.persistDrain(ctx, "restore", record); err != nil {
		t.Fatalf("restore: %v", err)
	}
	records, _ = store.List(ctx)
	if len(records) != 0 {
		t.Fatalf("restore left records = %+v", records)
	}
}

func TestRouteRestoreClearsBackendDrains(t *testing.T) {
	store := drains.NewMemoryStore()
	srv := &Server{drains: store}
	ctx := context.Background()
	route := model.DrainRecord{Scope: model.DrainScopeRoute, Account: "monitoring", Service: "grafana-edge", ExternalPort: 3000}
	backend := model.DrainRecord{
		Scope: model.DrainScopeBackend, Account: "monitoring", Service: "grafana-edge", ExternalPort: 3000,
		BackendIP: "10.0.0.1", BackendPort: 3000,
	}
	unrelated := model.DrainRecord{Scope: model.DrainScopeRoute, Account: "default", Service: "other", ExternalPort: 4000}
	for _, record := range []model.DrainRecord{route, backend, unrelated} {
		if _, err := srv.persistDrain(ctx, "drain", record); err != nil {
			t.Fatalf("drain %s: %v", record.Service, err)
		}
	}
	if _, err := srv.persistDrain(ctx, "restore", route); err != nil {
		t.Fatalf("restore route: %v", err)
	}
	records, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(records) != 1 || records[0].Service != "other" {
		t.Fatalf("records after route restore = %+v", records)
	}
}

type drainAwareStats struct {
	*fakeStats
	records []model.DrainRecord
}

func (d *drainAwareStats) SetDrainRecords(records []model.DrainRecord) {
	d.records = append([]model.DrainRecord(nil), records...)
}

func TestControlAppliesDrainRecordsLocally(t *testing.T) {
	stats := &drainAwareStats{fakeStats: &fakeStats{stats: statsForRoute()}}
	store := drains.NewMemoryStore()
	handler := HTTPServicesHandlerWithOptions(seededState(t), HandlerOptions{
		Stats: stats, Drains: store, DrainTTL: 24 * time.Hour,
	})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/routes/19443/drain", strings.NewReader(`{"ttl":"2h"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("drain = %d %s", rec.Code, rec.Body.String())
	}
	if len(stats.records) != 1 || stats.records[0].Scope != model.DrainScopeRoute {
		t.Fatalf("applied records after drain = %+v", stats.records)
	}
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/routes/19443/restore", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("restore = %d %s", rec.Code, rec.Body.String())
	}
	if len(stats.records) != 0 {
		t.Fatalf("applied records after restore = %+v", stats.records)
	}
}

func TestMeEndpointExposesIdentity(t *testing.T) {
	handler := HTTPServicesHandlerWithOptions(seededState(t), HandlerOptions{
		Auth: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), UserInfo{
					Authenticated: true, Principal: "alice", Email: "alice@example.com", Groups: []string{"sre"}, Auth: "oidc",
				})))
			})
		},
	})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/me", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/me = %d", rec.Code)
	}
	var got UserInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !got.Authenticated || got.Principal != "alice" || got.Auth != "oidc" || len(got.Groups) != 1 {
		t.Fatalf("identity = %+v", got)
	}
}

func TestMeEndpointAnonymous(t *testing.T) {
	handler := HTTPServicesHandlerWithOptions(seededState(t), HandlerOptions{})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/me", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/me = %d", rec.Code)
	}
	var got UserInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Authenticated {
		t.Fatalf("anonymous identity = %+v", got)
	}
}

func TestDeleteDrainAppliesEmptyRecordSet(t *testing.T) {
	stats := &drainAwareStats{fakeStats: &fakeStats{stats: statsForRoute()}}
	store := drains.NewMemoryStore()
	handler := HTTPServicesHandlerWithOptions(seededState(t), HandlerOptions{
		Stats: stats, Drains: store, DrainTTL: 24 * time.Hour,
	})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/routes/19443/drain", strings.NewReader(`{"ttl":"2h"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("drain = %d %s", rec.Code, rec.Body.String())
	}
	records, _ := store.List(context.Background())
	if len(records) != 1 {
		t.Fatalf("records = %+v", records)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/drains/"+records[0].ID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body.String())
	}
	if len(stats.records) != 0 {
		t.Fatalf("applied records after delete = %+v", stats.records)
	}
}
