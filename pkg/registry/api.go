package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rydzu/ainfra/lb/pkg/drains"
	"github.com/rydzu/ainfra/lb/pkg/model"
	"github.com/rydzu/ainfra/lb/pkg/proxy"
)

// StatsProvider is implemented by the proxy engine in edge mode. A standalone
// registry has no data plane, so the UI and lbctl report stats as unknown and
// control operations return 503.
type StatsProvider interface {
	SnapshotStats() model.EdgeStats
	DrainRoute(port int32) error
	RestoreRoute(port int32) error
	DrainBackend(port int32, ip string, backendPort int32) error
	RestoreBackend(port int32, ip string, backendPort int32) error
}

type Server struct {
	state        *State
	stats        StatsProvider
	drains       drains.Store
	ttl          time.Duration
	vpnDNSSuffix string
}

type HandlerOptions struct {
	AuthToken string
	Stats     StatsProvider
	// Drains persists operator drains. When nil, drains remain process-local.
	Drains drains.Store
	// DrainTTL is the default operator-drain TTL. Zero keeps the 24h default;
	// use an explicit "0" TTL in a request for an indefinite drain.
	DrainTTL time.Duration
	// Auth optionally replaces the token middleware. It must mount its own
	// login routes and enforce data/control authorization.
	Auth func(http.Handler) http.Handler
	// PublicUI serves the static dashboard shell at / and /ui without auth.
	// Data and control endpoints still require the bearer token. This lets the
	// browser prompt for a token without embedding it in the HTML.
	PublicUI bool
	// VPNDNSSuffix enables VPN DNS names for each route when set (for example
	// "lb.strata.local" yields "<port>.lb.strata.local" and
	// "<service>.lb.strata.local"). Empty disables the VPN DNS surface.
	VPNDNSSuffix string
}

type actorKey struct{}

// UserInfo is the authenticated caller identity exposed to the dashboard.
type UserInfo struct {
	Authenticated bool     `json:"authenticated"`
	Principal     string   `json:"principal,omitempty"`
	Email         string   `json:"email,omitempty"`
	Groups        []string `json:"groups,omitempty"`
	Auth          string   `json:"auth,omitempty"`
}

type userKey struct{}

// WithActor tags a request context with the authenticated principal.
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, strings.TrimSpace(actor))
}

// WithUser tags a request context with the authenticated caller identity.
func WithUser(ctx context.Context, user UserInfo) context.Context {
	return context.WithValue(ctx, userKey{}, user)
}

// UserFrom returns the authenticated caller identity, if the middleware set it.
func UserFrom(ctx context.Context) (UserInfo, bool) {
	user, ok := ctx.Value(userKey{}).(UserInfo)
	return user, ok
}

func actorFrom(ctx context.Context) string {
	actor, _ := ctx.Value(actorKey{}).(string)
	return strings.TrimSpace(actor)
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	writeJSON(w, http.StatusOK, buildOverview(s.state, s.stats, s.vpnDNSSuffix))
}

func (s *Server) routes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	overview := buildOverview(s.state, s.stats, s.vpnDNSSuffix)
	writeJSON(w, http.StatusOK, map[string]any{"routes": overview.Routes})
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	port, err := parsePort(r.PathValue("port"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	overview := buildOverview(s.state, s.stats, s.vpnDNSSuffix)
	for _, route := range overview.Routes {
		if route.ExternalPort == port {
			writeJSON(w, http.StatusOK, route)
			return
		}
	}
	writeJSONError(w, http.StatusNotFound, "route not found")
}

func (s *Server) controlRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	if s.stats == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "data plane not attached")
		return
	}
	port, err := parsePort(r.PathValue("port"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	action := r.PathValue("action")
	if action != "drain" && action != "restore" {
		writeJSONError(w, http.StatusNotFound, "unknown action")
		return
	}
	route, ok := browserRoute(s.state, s.stats, port, s.vpnDNSSuffix)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "route not found")
		return
	}
	reason, expiresAt := readDrainRequest(r, s.ttl)
	actor := actorFrom(r.Context())
	if actor == "" {
		actor = "service:lb-edge"
	}
	record := model.DrainRecord{
		Scope: model.DrainScopeRoute, Account: route.Account, Service: route.ServiceName,
		ExternalPort: port, Reason: reason, Actor: actor, ExpiresAt: expiresAt,
	}
	persisted, err := s.persistDrain(r.Context(), action, record)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if action == "drain" {
		err = s.stats.DrainRoute(port)
	} else {
		err = s.stats.RestoreRoute(port)
	}
	if err != nil {
		writeControlError(w, port, "", action, err)
		return
	}
	log.Printf("lb-control action=%s route=%d actor=%q persisted=%v remote=%s", action, port, actor, persisted, r.RemoteAddr)
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "route": port, "action": action,
		"persisted": persisted, "store": storeName(persisted), "actor": actor,
		"expires_at": expiresAt,
	})
}

func (s *Server) controlBackend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w)
		return
	}
	if s.stats == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "data plane not attached")
		return
	}
	port, err := parsePort(r.PathValue("port"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	backendPort, err := parsePort(r.PathValue("backendPort"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	ip := r.PathValue("ip")
	action := r.PathValue("action")
	if action != "drain" && action != "restore" {
		writeJSONError(w, http.StatusNotFound, "unknown action")
		return
	}
	route, ok := browserRoute(s.state, s.stats, port, s.vpnDNSSuffix)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "route not found")
		return
	}
	reason, expiresAt := readDrainRequest(r, s.ttl)
	actor := actorFrom(r.Context())
	if actor == "" {
		actor = "service:lb-edge"
	}
	record := model.DrainRecord{
		Scope: model.DrainScopeBackend, Account: route.Account, Service: route.ServiceName,
		ExternalPort: port, BackendIP: ip, BackendPort: backendPort,
		Reason: reason, Actor: actor, ExpiresAt: expiresAt,
	}
	persisted, err := s.persistDrain(r.Context(), action, record)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if action == "drain" {
		err = s.stats.DrainBackend(port, ip, backendPort)
	} else {
		err = s.stats.RestoreBackend(port, ip, backendPort)
	}
	if err != nil {
		writeControlError(w, port, fmt.Sprintf("%s:%d", ip, backendPort), action, err)
		return
	}
	log.Printf("lb-control action=%s route=%d backend=%s:%d actor=%q persisted=%v remote=%s", action, port, ip, backendPort, actor, persisted, r.RemoteAddr)
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "route": port, "backend": fmt.Sprintf("%s:%d", ip, backendPort), "action": action,
		"persisted": persisted, "store": storeName(persisted), "actor": actor,
		"expires_at": expiresAt,
	})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	user, ok := UserFrom(r.Context())
	if !ok {
		user = UserInfo{Authenticated: false}
	}
	writeJSON(w, http.StatusOK, user)
}

func (s *Server) listDrains(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w)
		return
	}
	if s.drains == nil {
		writeJSON(w, http.StatusOK, map[string]any{"drains": []model.DrainRecord{}, "persisted": false})
		return
	}
	records, err := s.drains.List(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	active := records[:0]
	for _, record := range records {
		if record.ExpiresAt == nil || record.ExpiresAt.After(time.Now().UTC()) {
			active = append(active, record)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"drains": active, "persisted": true})
}

func (s *Server) deleteDrain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeMethodNotAllowed(w)
		return
	}
	if s.drains == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "drain store not configured")
		return
	}
	id := r.PathValue("id")
	records, err := s.drains.List(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	var found *model.DrainRecord
	for i := range records {
		if records[i].ID == id {
			found = &records[i]
			break
		}
	}
	if found == nil {
		writeJSONError(w, http.StatusNotFound, "drain record not found")
		return
	}
	if err := s.drains.Delete(r.Context(), id); err != nil && !errors.Is(err, drains.ErrNotFound) {
		writeJSONError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	s.refreshDrainRecords(r.Context())
	if s.stats != nil {
		if found.Scope == model.DrainScopeBackend {
			_ = s.stats.RestoreBackend(found.ExternalPort, found.BackendIP, found.BackendPort)
		} else {
			_ = s.stats.RestoreRoute(found.ExternalPort)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "deleted": id})
}

func browserRoute(state *State, stats StatsProvider, port int32, vpnDNSSuffix string) (model.RouteStatsResponse, bool) {
	overview := buildOverview(state, stats, vpnDNSSuffix)
	for _, route := range overview.Routes {
		if route.ExternalPort == port {
			return route, true
		}
	}
	return model.RouteStatsResponse{}, false
}

func readDrainRequest(r *http.Request, defaultTTL time.Duration) (string, *time.Time) {
	var body struct {
		Reason string `json:"reason"`
		TTL    string `json:"ttl"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body)
	}
	reason := strings.TrimSpace(body.Reason)
	if len(reason) > 512 {
		reason = reason[:512]
	}
	if strings.TrimSpace(body.TTL) == "0" || strings.EqualFold(strings.TrimSpace(body.TTL), "never") {
		return reason, nil
	}
	ttl := defaultTTL
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if strings.TrimSpace(body.TTL) != "" {
		if parsed, err := time.ParseDuration(strings.TrimSpace(body.TTL)); err == nil && parsed > 0 {
			ttl = parsed
		}
	}
	expires := time.Now().UTC().Add(ttl)
	return reason, &expires
}

func (s *Server) persistDrain(ctx context.Context, action string, record model.DrainRecord) (bool, error) {
	if s.drains == nil {
		return false, nil
	}
	// Normalize before deriving the stable ID: records created with an empty
	// account default to "default", and restore must address the same key the
	// durable Put used.
	record = drains.Normalize([]model.DrainRecord{record})[0]
	if action == "restore" {
		// Restoring a route clears every operator record for that route,
		// including backend-scoped records. Otherwise a backend drain keeps
		// re-applying after the route-level restore and the route appears stuck
		// in "draining".
		if record.Scope == model.DrainScopeRoute {
			records, err := s.drains.List(ctx)
			if err != nil {
				return true, err
			}
			for _, existing := range records {
				if !sameRoute(existing, record) {
					continue
				}
				if err := s.drains.Delete(ctx, existing.ID); err != nil && !errors.Is(err, drains.ErrNotFound) {
					return true, err
				}
			}
			s.refreshDrainRecords(ctx)
			return true, nil
		}
		if err := s.drains.Delete(ctx, record.ID); err != nil && !errors.Is(err, drains.ErrNotFound) {
			return true, err
		}
		s.refreshDrainRecords(ctx)
		return true, nil
	}
	if _, err := s.drains.Put(ctx, record); err != nil {
		return true, err
	}
	s.refreshDrainRecords(ctx)
	return true, nil
}

// refreshDrainRecords immediately applies the persisted record set to the
// local data plane. The KVS watch normally does this, but applying the write we
// just acknowledged avoids a window where a sync sees stale records and
// re-enables a backend the operator just drained.
func (s *Server) refreshDrainRecords(ctx context.Context) {
	if s.drains == nil {
		return
	}
	setter, ok := s.stats.(interface{ SetDrainRecords([]model.DrainRecord) })
	if !ok {
		return
	}
	records, err := s.drains.List(ctx)
	if err != nil {
		log.Printf("refresh drain records: %v", err)
		return
	}
	setter.SetDrainRecords(records)
}

func sameRoute(a, b model.DrainRecord) bool {
	if a.ExternalPort == b.ExternalPort {
		return true
	}
	return a.Service != "" && a.Service == b.Service && a.Account == b.Account
}

func storeName(persisted bool) string {
	if persisted {
		return "durable"
	}
	return "memory"
}

func writeControlError(w http.ResponseWriter, port int32, backend, action string, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, proxy.ErrRouteNotFound), errors.Is(err, proxy.ErrBackendNotFound):
		status = http.StatusNotFound
	case errors.Is(err, proxy.ErrDataPlaneUnavailable):
		status = http.StatusServiceUnavailable
	}
	writeJSONError(w, status, err.Error())
}

func normalizeVPNDNSSuffix(suffix string) string {
	suffix = strings.ToLower(strings.TrimSpace(suffix))
	suffix = strings.Trim(suffix, ".")
	return suffix
}

func validDNSLabel(label string) bool {
	if label == "" || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return false
	}
	return true
}

func vpnHostnamesForRoute(port int32, serviceName, suffix string) []string {
	suffix = normalizeVPNDNSSuffix(suffix)
	if suffix == "" || port <= 0 || port > 65535 {
		return nil
	}
	portHost := fmt.Sprintf("%d.%s", port, suffix)
	out := []string{portHost}
	name := strings.ToLower(strings.TrimSpace(serviceName))
	if validDNSLabel(name) {
		serviceHost := name + "." + suffix
		if serviceHost != portHost {
			out = append(out, serviceHost)
		}
	}
	return out
}

func buildOverview(state *State, stats StatsProvider, vpnDNSSuffix string) model.OverviewResponse {
	snap := state.Snapshot()
	suffix := normalizeVPNDNSSuffix(vpnDNSSuffix)
	out := model.OverviewResponse{
		GeneratedAt:  time.Now().UTC(),
		VPNEnabled:   suffix != "",
		VPNDNSSuffix: suffix,
	}
	var statsRoutes map[int32]model.RouteStats
	if stats != nil {
		edge := stats.SnapshotStats()
		out.P95DialMs = edge.P95DialMs
		statsRoutes = make(map[int32]model.RouteStats, len(edge.Routes))
		for _, route := range edge.Routes {
			statsRoutes[route.ExternalPort] = route
		}
	}

	for _, svc := range snap.Services {
		route := model.RouteStatsResponse{
			Account:      svc.Account,
			ServiceName:  svc.ServiceName,
			Protocol:     svc.Protocol,
			Description:  svc.Description,
			ExternalPort: svc.ExternalPort,
			Health:       "unknown",
			VPNHostnames: vpnHostnamesForRoute(svc.ExternalPort, svc.ServiceName, suffix),
		}
		statsRoute, attached := statsRoutes[svc.ExternalPort]
		if attached {
			route.ActiveConnections = statsRoute.ActiveConnections
			route.Health = statsRoute.Health
			route.OperatorDrained = statsRoute.OperatorDrained
			route.TLS = statsRoute.TLS
		}
		byTarget := make(map[string]model.BackendStats)
		if attached {
			for _, backend := range statsRoute.Backends {
				byTarget[fmt.Sprintf("%s:%d", backend.TargetIP, backend.TargetPort)] = backend
			}
		}
		for _, target := range svc.Backends {
			key := fmt.Sprintf("%s:%d", target.TargetIP, target.TargetPort)
			backend, ok := byTarget[key]
			if !ok {
				backend = model.BackendStats{TargetIP: target.TargetIP, TargetPort: target.TargetPort, State: "unknown"}
			}
			route.Backends = append(route.Backends, backend)
		}
		sort.Slice(route.Backends, func(i, j int) bool {
			if route.Backends[i].TargetIP == route.Backends[j].TargetIP {
				return route.Backends[i].TargetPort < route.Backends[j].TargetPort
			}
			return route.Backends[i].TargetIP < route.Backends[j].TargetIP
		})
		out.Routes = append(out.Routes, route)
		out.ActiveConnections += route.ActiveConnections
		out.TotalBackends += len(route.Backends)
		for _, backend := range route.Backends {
			if backend.State == "active" {
				out.HealthyBackends++
			}
		}
	}
	sort.Slice(out.Routes, func(i, j int) bool { return out.Routes[i].ExternalPort < out.Routes[j].ExternalPort })
	return out
}

func parsePort(value string) (int32, error) {
	parsed, err := strconv.ParseInt(value, 10, 32)
	if err != nil || parsed <= 0 || parsed > 65535 {
		return 0, fmt.Errorf("invalid port %q", value)
	}
	return int32(parsed), nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": message})
}

func writeMethodNotAllowed(w http.ResponseWriter) {
	w.WriteHeader(http.StatusMethodNotAllowed)
}
