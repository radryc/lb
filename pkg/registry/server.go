package registry

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/rydzu/ainfra/lb/pkg/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

//go:embed design/tokens.css
var tokensCSS string

//go:embed design/ui.css
var uiCSS string

//go:embed fonts/*.woff2
var fontFiles embed.FS

type GRPCServer struct {
	pb.UnimplementedDiscoveryRegistryServer
	state *State
}

func NewGRPCServer(state *State) *GRPCServer {
	return &GRPCServer{state: state}
}

func (s *GRPCServer) RegisterService(ctx context.Context, req *pb.RegisterServiceRequest) (*pb.RegisterServiceResponse, error) {
	externalPort, err := s.state.Register(req)
	if err != nil {
		return nil, err
	}
	return &pb.RegisterServiceResponse{ExternalPort: externalPort}, nil
}

func (s *GRPCServer) DeregisterService(ctx context.Context, req *pb.DeregisterServiceRequest) (*pb.DeregisterServiceResponse, error) {
	removed, err := s.state.Deregister(req)
	if err != nil {
		return nil, err
	}
	return &pb.DeregisterServiceResponse{Removed: removed}, nil
}

func (s *GRPCServer) ListServices(ctx context.Context, req *pb.ListServicesRequest) (*pb.ListServicesResponse, error) {
	return s.state.ListResponse(), nil
}

// BearerAuthUnaryInterceptor enforces bearer token authentication on every
// registry RPC, including read-only calls such as ListServices, when authToken
// is non-empty. Health endpoints are served over HTTP and are exempt.
func BearerAuthUnaryInterceptor(authToken string) grpc.UnaryServerInterceptor {
	expected := strings.TrimSpace(authToken)
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if expected == "" {
			return handler(ctx, req)
		}
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "missing bearer token")
		}
		for _, auth := range md.Get("authorization") {
			if bearerTokenMatch(auth, expected) {
				return handler(ctx, req)
			}
		}
		return nil, status.Error(codes.Unauthenticated, "invalid or missing bearer token")
	}
}

// HTTPServicesHandlerWithAuth wraps HTTPServicesHandler with optional bearer
// token authentication. When authToken is empty, all endpoints remain open.
// /healthz is always exempt so liveness/readiness probes continue to work.
func HTTPServicesHandlerWithAuth(state *State, authToken string) http.Handler {
	return HTTPServicesHandlerWithOptions(state, HandlerOptions{AuthToken: authToken})
}

// HTTPServicesHandlerWithStats attaches data-plane stats and control endpoints
// for edge mode. The dashboard shell is public so a browser can prompt for the
// bearer token; /api/* and /services stay protected when a token is configured.
func HTTPServicesHandlerWithStats(state *State, authToken string, stats StatsProvider) http.Handler {
	return HTTPServicesHandlerWithOptions(state, HandlerOptions{AuthToken: authToken, Stats: stats, PublicUI: true})
}

// HTTPServicesHandlerWithOptions builds the registry HTTP handler. A blank
// token disables auth for local development.
func HTTPServicesHandlerWithOptions(state *State, opts HandlerOptions) http.Handler {
	base := newBaseHandler(state, opts)
	if opts.Auth != nil {
		return opts.Auth(base)
	}
	if strings.TrimSpace(opts.AuthToken) == "" {
		return base
	}
	return authMiddleware(base, opts.AuthToken, opts.PublicUI)
}

func authMiddleware(base http.Handler, authToken string, publicUI bool) http.Handler {
	expected := strings.TrimSpace(authToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || (publicUI && isPublicUIPath(r.URL.Path)) {
			base.ServeHTTP(w, r)
			return
		}
		// SSO is not configured in token-only mode. Send the dashboard's
		// sign-in link back to the shell instead of returning 401.
		if publicUI && strings.HasPrefix(r.URL.Path, "/auth/") {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if !bearerTokenMatch(r.Header.Get("Authorization"), expected) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="lb-registry"`)
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if expected != "" {
			r = r.WithContext(WithUser(r.Context(), UserInfo{
				Authenticated: true, Principal: "service-token", Auth: "token",
			}))
		}
		base.ServeHTTP(w, r)
	})
}

func isPublicUIPath(path string) bool {
	return path == "/" || path == "/ui" || strings.HasPrefix(path, "/fonts/")
}

func bearerTokenMatch(header, expected string) bool {
	if expected == "" {
		return true
	}
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return false
	}
	got := strings.TrimSpace(header[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

// HTTPServicesHandler keeps the historical unauthenticated handler entrypoint.
func HTTPServicesHandler(state *State) http.Handler {
	return newBaseHandler(state, HandlerOptions{})
}

func newBaseHandler(state *State, opts HandlerOptions) http.Handler {
	mux := http.NewServeMux()
	srv := &Server{state: state, stats: opts.Stats, drains: opts.Drains, ttl: opts.DrainTTL, vpnDNSSuffix: opts.VPNDNSSuffix}

	fonts, err := fs.Sub(fontFiles, "fonts")
	if err != nil {
		panic(fmt.Sprintf("registry: embedded fonts unavailable: %v", err))
	}
	mux.Handle("/fonts/", http.StripPrefix("/fonts/", http.FileServer(http.FS(fonts))))

	mux.HandleFunc("/services", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(state.Snapshot()); err != nil {
			log.Printf("encode /services response: %v", err)
		}
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /api/me", srv.me)
	mux.HandleFunc("GET /api/overview", srv.overview)
	mux.HandleFunc("GET /api/routes", srv.routes)
	mux.HandleFunc("GET /api/routes/{port}", srv.route)
	mux.HandleFunc("POST /api/routes/{port}/{action}", srv.controlRoute)
	mux.HandleFunc("POST /api/routes/{port}/backends/{ip}/{backendPort}/{action}", srv.controlBackend)
	mux.HandleFunc("GET /api/drains", srv.listDrains)
	mux.HandleFunc("DELETE /api/drains/{id}", srv.deleteDrain)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeJSONError(w, http.StatusNotFound, "not found")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/ui" {
			http.NotFound(w, r)
			return
		}
		snap := state.Snapshot()
		reqHost := sanitizeHost(r.Host)

		// Group services by account, sort for stable output.
		byAccount := map[string][]serviceUI{}
		for _, svc := range snap.Services {
			acc := svc.Account
			if acc == "" {
				acc = "default"
			}
			proto := strings.ToLower(svc.Protocol)
			scheme := "http"
			if proto == "grpc" {
				scheme = "grpc"
			}
			// Build the host from the sanitized request host so the link works from any machine.
			host := net.JoinHostPort(reqHost, strconv.Itoa(int(svc.ExternalPort)))
			url := fmt.Sprintf("%s://%s", scheme, host)
			byAccount[acc] = append(byAccount[acc], serviceUI{
				Name:        svc.ServiceName,
				Port:        svc.ExternalPort,
				Protocol:    svc.Protocol,
				Description: svc.Description,
				URL:         url,
			})
		}
		accounts := make([]string, 0, len(byAccount))
		for a := range byAccount {
			accounts = append(accounts, a)
		}
		sort.Strings(accounts)
		groups := make([]uiGroup, 0, len(accounts))
		for _, a := range accounts {
			svcs := byAccount[a]
			sort.Slice(svcs, func(i, j int) bool { return svcs[i].Port < svcs[j].Port })
			groups = append(groups, uiGroup{Account: a, Services: svcs})
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := renderUI(w, groups); err != nil {
			log.Printf("render ui: %v", err)
		}
	})
	return mux
}

type serviceUI struct {
	Name        string
	Port        int32
	Protocol    string
	Description string
	URL         string
}

func sanitizeHost(raw string) string {
	if raw == "" {
		return "localhost"
	}
	for _, r := range raw {
		if !isValidHostChar(r) {
			return "localhost"
		}
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		if h == "" {
			return "localhost"
		}
		return h
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		inner := strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
		if inner != "" && net.ParseIP(inner) != nil {
			return inner
		}
		return "localhost"
	}
	if strings.Contains(raw, ":") && net.ParseIP(raw) == nil {
		return "localhost"
	}
	return raw
}

func isValidHostChar(r rune) bool {
	return (r >= 'a' && r <= 'z') ||
		(r >= 'A' && r <= 'Z') ||
		(r >= '0' && r <= '9') ||
		r == '.' || r == '-' || r == ':' || r == '[' || r == ']' || r == '_'
}

type uiGroup struct {
	Account  string
	Services []serviceUI
}

const uiHead = `<!DOCTYPE html>
<html lang="en" data-theme="midnight">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LB Edge — Routes</title>
<script>
(function () {
  try {
    var THEME_KEY = "strata.theme";
    var LEGACY_THEME_KEY = "lb.theme";
    var theme = localStorage.getItem(THEME_KEY) || localStorage.getItem(LEGACY_THEME_KEY);
    if (!theme) theme = "system";
    var resolved = theme;
    if (theme === "system") {
      resolved = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches
        ? "daylight"
        : "midnight";
    }
    document.documentElement.setAttribute("data-theme", resolved);
    document.documentElement.dataset.themePreference = theme;
  } catch (e) { /* localStorage unavailable */ }
})();
</script>
<style>`

const uiLocalCSS = `@font-face {
  font-family: "Manrope";
  src: url("/fonts/manrope-latin.woff2") format("woff2");
  font-style: normal;
  font-weight: 400 800;
  font-display: swap;
}
@font-face {
  font-family: "Space Grotesk";
  src: url("/fonts/space-grotesk-latin.woff2") format("woff2");
  font-style: normal;
  font-weight: 500 700;
  font-display: swap;
}
@font-face {
  font-family: "JetBrains Mono";
  src: url("/fonts/jetbrains-mono-latin.woff2") format("woff2");
  font-style: normal;
  font-weight: 400 600;
  font-display: swap;
}
/* Base reset. The shared ui.css primitives assume the host app supplies a
   preflight/reset (the React and Guardian UIs get it from Tailwind). This page
   is standalone, so without it native <button> chrome leaks through the
   sidebar nav and other controls. */
*,
*::before,
*::after { box-sizing: border-box; }
html, body { min-height: 100%; margin: 0; }
button, input, select, textarea { font: inherit; }
button {
  cursor: pointer;
  color: inherit;
  background: none;
  border: 0;
}
body {
  background: var(--strata-bg);
  color: var(--strata-text);
  font-family: var(--strata-font-ui);
  font-size: var(--strata-text-base);
  line-height: 1.5;
  font-variant-numeric: tabular-nums;
}
a { color: inherit; }
.s-app { min-height: 100vh; }
.lb-brand {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  color: var(--strata-text);
  font-family: var(--strata-font-display);
  font-weight: 700;
  text-decoration: none;
}
.lb-brand__dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
  background: var(--strata-accent);
  box-shadow: 0 0 0 3px var(--strata-overlay-soft);
}
.theme-picker {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 4px 0 8px;
  border: 1px solid var(--strata-border);
  border-radius: 999px;
  color: var(--strata-text-secondary);
  background: var(--strata-elevated);
  cursor: pointer;
}
.theme-picker:hover { border-color: var(--strata-border-strong); }
.theme-picker-swatch {
  width: 10px;
  height: 10px;
  flex: 0 0 auto;
  border-radius: 50%;
  background: var(--strata-accent);
  box-shadow: 0 0 0 1px var(--strata-border-strong) inset;
}
.theme-picker select {
  min-height: 0;
  padding: 0 2px;
  border: 0;
  outline: none;
  background: transparent;
  color: var(--strata-text-secondary);
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
.theme-picker select option { background: var(--strata-panel); color: var(--strata-text); }
.lb-content { max-width: 1200px; }
.lb-group { margin-top: 28px; }
.lb-group__title {
  margin: 0 0 10px;
  color: var(--strata-text-tertiary);
  font-size: 12px;
  font-weight: 800;
  letter-spacing: 0.12em;
  text-transform: uppercase;
}
.lb-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 12px;
}
.lb-card {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 14px 16px;
  text-decoration: none;
  transition: border-color var(--strata-fast) var(--strata-ease),
    background var(--strata-fast) var(--strata-ease);
}
.lb-card:hover {
  border-color: var(--strata-accent);
  background: var(--strata-elevated);
}
.lb-card__top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}
.lb-card__name {
  overflow: hidden;
  color: var(--strata-text);
  font-weight: 700;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.lb-card__port {
  color: var(--strata-text-secondary);
  font-family: var(--strata-font-mono);
  font-size: 12px;
}
.lb-card__desc {
  overflow: hidden;
  color: var(--strata-text-tertiary);
  font-size: 12px;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.lb-badge--http {
  color: var(--strata-accent);
  border-color: color-mix(in oklab, var(--strata-accent) 32%, transparent);
  background: color-mix(in oklab, var(--strata-accent) 10%, transparent);
}
.lb-badge--grpc {
  color: var(--strata-ai);
  border-color: color-mix(in oklab, var(--strata-ai) 32%, transparent);
  background: color-mix(in oklab, var(--strata-ai) 10%, transparent);
}
.lb-badge--tcp { color: var(--strata-text-secondary); }

.lb-ops { margin-bottom: 26px; }
.lb-ops-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 10px;
}
.lb-ops-head h2 { margin: 0; color: var(--strata-text); font-family: var(--strata-font-display); font-size: 18px; letter-spacing: -0.02em; }
.lb-ops-head p { margin: 4px 0 0; color: var(--strata-text-tertiary); font-size: 12px; }
.lb-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.lb-kpis {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 12px;
}
.lb-kpi {
  padding: 12px 14px;
  border: 1px solid var(--strata-border);
  border-radius: var(--strata-radius-md);
  background: var(--strata-panel);
}
.lb-kpi__label { display: block; color: var(--strata-text-tertiary); font-family: var(--strata-font-mono); font-size: 12px; letter-spacing: .12em; text-transform: uppercase; }
.lb-kpi__value { display: block; margin-top: 5px; color: var(--strata-text); font-family: var(--strata-font-display); font-size: 23px; line-height: 1; letter-spacing: -.03em; }
.lb-kpi__sub { display: block; margin-top: 3px; color: var(--strata-text-tertiary); font-size: 12px; }
.lb-tokenbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 10px;
  padding: 9px 11px;
  border: 1px solid color-mix(in oklab, var(--strata-warning) 30%, transparent);
  border-radius: var(--strata-radius-sm);
  background: color-mix(in oklab, var(--strata-warning) 8%, transparent);
  color: var(--strata-text-secondary);
  font-size: 12px;
}
.lb-tokenbar input {
  min-height: 28px;
  padding: 4px 8px;
  border: 1px solid var(--strata-border);
  border-radius: 6px;
  background: var(--strata-input);
  color: var(--strata-text);
  font: inherit;
  font-size: 12px;
  outline: none;
}
.lb-tokenbar input:focus { border-color: var(--strata-accent); }
.lb-error {
  margin-bottom: 10px;
  padding: 8px 11px;
  border: 1px solid color-mix(in oklab, var(--strata-critical) 30%, transparent);
  border-radius: var(--strata-radius-sm);
  background: color-mix(in oklab, var(--strata-critical) 8%, transparent);
  color: var(--strata-critical);
  font-size: 12px;
}
.lb-route-card { overflow: hidden; margin-bottom: 12px; }
.lb-route-card__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 12px 14px;
  border-bottom: 1px solid var(--strata-border);
}
.lb-route-card__head h3 { margin: 0; color: var(--strata-text); font-size: 13px; }
.lb-route-table-wrap { overflow-x: auto; }
.lb-route-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.lb-route-table th, .lb-route-table td { padding: 8px 10px; border-bottom: 1px solid var(--strata-border); text-align: left; white-space: nowrap; }
.lb-route-table th { color: var(--strata-text-tertiary); font-family: var(--strata-font-mono); font-size: 12px; font-weight: 600; letter-spacing: .1em; text-transform: uppercase; }
.lb-route-table td { color: var(--strata-text-secondary); }
.lb-route-table tbody tr:hover td { background: var(--strata-hover); }
.lb-route-table tbody tr:last-child td { border-bottom: 0; }
.lb-route-table code { color: var(--strata-accent); font-family: var(--strata-font-mono); font-size: 12px; }
.lb-route-service { display: grid; gap: 2px; }
.lb-route-service strong { color: var(--strata-text); font-size: 12px; }
.lb-route-service small { color: var(--strata-text-tertiary); font-family: var(--strata-font-mono); font-size: 12px; }
.lb-vpn-names { display: grid; gap: 3px; }
.lb-vpn-name { display: inline-flex; align-items: center; gap: 4px; font-family: var(--strata-font-mono); font-size: 12px; }
.lb-vpn-name .lb-copy { margin-left: 0; }
.lb-route-backends { display: grid; gap: 2px; font-family: var(--strata-font-mono); font-size: 12px; }
.lb-backend-state { color: var(--strata-text-tertiary); font-size: 12px; }
.lb-backend-state.is-active { color: var(--strata-healthy); }
.lb-backend-state.is-draining { color: var(--strata-warning); }
.lb-backend-state.is-unhealthy { color: var(--strata-critical); }
.lb-health { display: inline-flex; align-items: center; gap: 5px; padding: 2px 7px; border: 1px solid var(--strata-border); border-radius: 999px; font-family: var(--strata-font-mono); font-size: 12px; text-transform: uppercase; }
.lb-health::before { content: ""; width: 5px; height: 5px; border-radius: 50%; background: currentColor; }
.lb-health.is-healthy { color: var(--strata-healthy); border-color: color-mix(in oklab, var(--strata-healthy) 30%, transparent); background: color-mix(in oklab, var(--strata-healthy) 8%, transparent); }
.lb-health.is-degraded, .lb-health.is-draining { color: var(--strata-warning); border-color: color-mix(in oklab, var(--strata-warning) 30%, transparent); background: color-mix(in oklab, var(--strata-warning) 8%, transparent); }
.lb-health.is-down, .lb-health.is-unhealthy { color: var(--strata-critical); border-color: color-mix(in oklab, var(--strata-critical) 30%, transparent); background: color-mix(in oklab, var(--strata-critical) 8%, transparent); }
.lb-health.is-unknown { color: var(--strata-text-tertiary); }
.lb-route-actions { display: flex; gap: 5px; }
.lb-route-actions button {
  min-height: 24px;
  padding: 3px 8px;
  border: 1px solid var(--strata-border);
  border-radius: 6px;
  background: transparent;
  color: var(--strata-text-secondary);
  font: inherit;
  font-size: 12px;
  cursor: pointer;
}
.lb-route-actions button:hover:not(:disabled) { border-color: var(--strata-border-strong); background: var(--strata-hover); color: var(--strata-text); }
.lb-route-actions button:disabled { opacity: .4; cursor: not-allowed; }
.lb-route-empty { padding: 22px 14px; color: var(--strata-text-tertiary); font-size: 12px; text-align: center; }
.lb-spark-card { display: flex; align-items: center; gap: 14px; padding: 10px 14px; border: 1px solid var(--strata-border); border-radius: var(--strata-radius-md); background: var(--strata-panel); }
.lb-spark-copy { min-width: 150px; }
.lb-spark-copy strong { display: block; color: var(--strata-text); font-size: 12px; }
.lb-spark-copy span { display: block; margin-top: 2px; color: var(--strata-text-tertiary); font-size: 12px; }
.lb-spark { flex: 1; min-width: 160px; height: 48px; }


.lb-notice {
  margin-bottom: 10px;
  padding: 9px 11px;
  border: 1px solid color-mix(in oklab, var(--strata-warning) 28%, transparent);
  border-radius: var(--strata-radius-sm);
  background: color-mix(in oklab, var(--strata-warning) 7%, transparent);
  color: var(--strata-text-secondary);
  font-size: 12px;
}
.lb-notice.is-critical {
  border-color: color-mix(in oklab, var(--strata-critical) 30%, transparent);
  background: color-mix(in oklab, var(--strata-critical) 8%, transparent);
  color: var(--strata-critical);
}
.lb-filterbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 7px;
  margin-bottom: 12px;
}
.lb-filter-input, .lb-select {
  min-height: 30px;
  padding: 5px 9px;
  border: 1px solid var(--strata-border);
  border-radius: 7px;
  background: var(--strata-input);
  color: var(--strata-text);
  font: inherit;
  font-size: 12px;
  outline: none;
}
.lb-filter-input { flex: 1 1 220px; max-width: 360px; }
.lb-filter-input:focus, .lb-select:focus { border-color: var(--strata-accent); }
.lb-filter-input::placeholder { color: var(--strata-text-tertiary); }
.lb-filter-count { margin-left: auto; color: var(--strata-text-tertiary); font-family: var(--strata-font-mono); font-size: 12px; }
.lb-route-detail td { background: color-mix(in oklab, var(--strata-elevated) 60%, transparent); padding: 10px 14px 14px; white-space: normal; }
.lb-route-detail__head { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 8px; margin-bottom: 7px; }
.lb-route-detail__head strong { color: var(--strata-text); font-size: 12px; }
.lb-route-detail__head span { color: var(--strata-text-tertiary); font-family: var(--strata-font-mono); font-size: 12px; }
.lb-backend-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.lb-backend-table th, .lb-backend-table td { padding: 5px 7px; border-bottom: 1px solid var(--strata-border); text-align: left; }
.lb-backend-table th { color: var(--strata-text-tertiary); font-family: var(--strata-font-mono); font-size: 12px; letter-spacing: .08em; text-transform: uppercase; }
.lb-backend-table td { color: var(--strata-text-secondary); }
.lb-backend-table tr:last-child td { border-bottom: 0; }
.lb-backend-actions button {
  min-height: 22px;
  padding: 2px 7px;
  border: 1px solid var(--strata-border);
  border-radius: 5px;
  background: transparent;
  color: var(--strata-text-secondary);
  font: inherit;
  font-size: 12px;
  cursor: pointer;
}
.lb-backend-actions button:hover:not(:disabled) { border-color: var(--strata-border-strong); background: var(--strata-hover); color: var(--strata-text); }
.lb-backend-actions button:disabled { opacity: .4; cursor: not-allowed; }


.lb-user { display: flex; align-items: center; gap: 8px; }
.lb-user__name {
  max-width: 190px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  color: var(--strata-text-secondary);
  font-family: var(--strata-font-mono);
  font-size: 12px;
}
.lb-flash {
  margin-top: 12px;
  padding: 9px 12px;
  border: 1px solid color-mix(in oklab, var(--strata-success, #37b26c) 35%, var(--strata-border));
  border-radius: var(--strata-radius-md);
  background: color-mix(in oklab, var(--strata-success, #37b26c) 8%, var(--strata-panel));
  color: var(--strata-text-secondary);
  font-size: 12px;
}
.lb-flash.is-critical {
  border-color: color-mix(in oklab, var(--strata-warning) 40%, var(--strata-border));
  background: color-mix(in oklab, var(--strata-warning) 9%, var(--strata-panel));
  color: var(--strata-warning);
}
.lb-store-badge.is-memory {
  color: var(--strata-warning);
  border-color: color-mix(in oklab, var(--strata-warning) 35%, var(--strata-border));
}
.lb-drains-card { margin-top: 14px; }
.lb-drain-target strong { display: block; color: var(--strata-text); font-family: var(--strata-font-mono); font-size: 12px; }
.lb-drain-target small { display: block; margin-top: 2px; color: var(--strata-text-tertiary); font-size: 12px; }
.lb-drain-reason { max-width: 260px; white-space: normal; }
.lb-drain-actions button {
  min-height: 22px;
  padding: 2px 8px;
  border: 1px solid var(--strata-border);
  border-radius: 5px;
  background: transparent;
  color: var(--strata-text-secondary);
  font: inherit;
  font-size: 12px;
  cursor: pointer;
}
.lb-drain-actions button:hover { border-color: var(--strata-warning); color: var(--strata-warning); }
.lb-modal {
  position: fixed;
  inset: 0;
  z-index: 1000;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
  background: rgba(4, 8, 14, .66);
  backdrop-filter: blur(3px);
}
.lb-modal[hidden] { display: none; }
.lb-modal__panel {
  width: min(430px, 100%);
  padding: 20px;
  border: 1px solid var(--strata-border-strong);
  border-radius: var(--strata-radius-lg, 14px);
  background: var(--strata-panel);
  box-shadow: 0 24px 80px rgba(0, 0, 0, .45);
}
.lb-modal__panel h3 { margin: 0; color: var(--strata-text); font-family: var(--strata-font-display); font-size: 18px; }
.lb-modal__target { margin: 8px 0 0; color: var(--strata-text-secondary); font-size: 12px; }
.lb-field { display: block; margin-top: 15px; color: var(--strata-text-tertiary); font-family: var(--strata-font-mono); font-size: 12px; letter-spacing: .08em; text-transform: uppercase; }
.lb-field input {
  display: block;
  width: 100%;
  margin-top: 6px;
  padding: 9px 10px;
  border: 1px solid var(--strata-border);
  border-radius: var(--strata-radius-md);
  background: var(--strata-bg);
  color: var(--strata-text);
  font-family: var(--strata-font-sans);
  font-size: 12px;
  letter-spacing: normal;
  text-transform: none;
}
.lb-field input:focus { outline: none; border-color: var(--strata-accent); }
.lb-modal__hint { margin: 10px 0 0; color: var(--strata-text-tertiary); font-size: 12px; }
.lb-modal__hint code { color: var(--strata-accent); }
.lb-modal__actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 18px; }


.lb-listener-link { color: var(--strata-accent); text-decoration: none; border-bottom: 1px dotted color-mix(in oklab, var(--strata-accent) 55%, transparent); }
.lb-listener-link:hover { color: var(--strata-text); border-bottom-color: var(--strata-text); }
.lb-copy {
  margin-left: 5px;
  padding: 1px 5px;
  border: 1px solid var(--strata-border);
  border-radius: 4px;
  background: transparent;
  color: var(--strata-text-tertiary);
  font: inherit;
  font-size: 12px;
  letter-spacing: .04em;
  cursor: pointer;
}
.lb-copy:hover { border-color: var(--strata-accent); color: var(--strata-accent); }

.lb-view[hidden] { display: none !important; }
@media (max-width: 900px) {
  .lb-kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 640px) {
  .s-topbar { padding: 0 12px; }
  .s-content { padding: var(--strata-space-4); }
  .lb-grid { grid-template-columns: 1fr; }
  .lb-kpis { grid-template-columns: 1fr; }
  .lb-spark-card { flex-wrap: wrap; }
  .lb-filter-input { max-width: none; }
}
`

const uiBodyStart = `
  .lb-info-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin-top: 12px; }
  .lb-info-card { padding: 16px; }
  .lb-info-card h4 { margin: 0 0 6px; color: var(--strata-text); font-size: 13px; font-weight: 650; }
  .lb-info-card p { margin: 0; color: var(--strata-text-secondary); font-size: 12px; line-height: 1.55; }
  .lb-route-actions button[data-route-action="drain"],
  .lb-backend-actions button[data-backend-action="drain"] {
    color: var(--strata-warning);
    border-color: color-mix(in oklab, var(--strata-warning) 38%, var(--strata-border));
  }
  .lb-route-actions button[data-route-action="restore"],
  .lb-backend-actions button[data-backend-action="restore"] {
    color: var(--strata-accent-text);
    border-color: color-mix(in oklab, var(--strata-accent) 38%, var(--strata-border));
  }
  @media (max-width: 900px) {
    .lb-info-grid { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<a class="s-skip-link" href="#main-content">Skip to content</a>
<div class="s-app">
<aside class="s-sidebar" aria-label="LB Edge views">
  <div class="s-sidebar__brand">
    <a class="lb-brand" href="/"><span class="lb-brand__dot" aria-hidden="true"></span><span>LB Edge</span></a>
  </div>
  <nav class="s-sidebar__nav" aria-label="LB Edge views">
    <button class="s-nav-item is-active" type="button" data-lb-view="routes" aria-current="page">Routes</button>
    <button class="s-nav-item" type="button" data-lb-view="upstreams">Upstreams</button>
    <button class="s-nav-item" type="button" data-lb-view="connections">Connections</button>
    <button class="s-nav-item" type="button" data-lb-view="failover">Failover</button>
  </nav>
</aside>
<main class="s-main" id="main-content">
<header class="s-topbar">
  <button class="s-icon-btn s-sidebar-toggle" type="button" id="lbSidebarToggle" aria-label="Toggle navigation">☰</button>
  <div class="s-topbar__crumb">
    <span>LB Edge</span>
    <span class="s-topbar__sep">/</span>
    <strong class="s-topbar__title" id="lbPageTitle">Routes</strong>
  </div>
  <div class="s-topbar__spacer"></div>
  <div class="s-topbar__actions">
    <div class="lb-user" id="lbUser" hidden>
      <span class="lb-user__name" id="lbUserName"></span>
      <button class="s-btn s-btn-secondary" type="button" id="lbUserOut">Sign out</button>
    </div>
    <label class="theme-picker" title="Color theme">
      <span class="theme-picker-swatch" aria-hidden="true"></span>
      <select id="themeSelect" aria-label="Color theme">
        <option value="system">System</option>
        <option value="midnight">Midnight</option>
        <option value="daylight">Daylight</option>
        <option value="graphite">Graphite</option>
        <option value="ocean">Ocean</option>
        <option value="forest">Forest</option>
      </select>
    </label>
  </div>
</header>
<div class="s-content lb-content">
`

const uiTail = `</div>
</main>
</div>
<script>
(function () {
  var THEME_KEY = "strata.theme";
  var LEGACY_THEME_KEY = "lb.theme";
  var LANDING_THEME_KEY = "strata-theme";
  var THEMES = ["system", "midnight", "daylight", "graphite", "ocean", "forest"];

  function isTheme(value) {
    return THEMES.indexOf(value) !== -1;
  }

  function resolveTheme(theme) {
    if (theme !== "system") return isTheme(theme) ? theme : "midnight";
    try {
      return window.matchMedia("(prefers-color-scheme: light)").matches ? "daylight" : "midnight";
    } catch (e) {
      return "midnight";
    }
  }

  function readStoredTheme() {
    try {
      var stored = localStorage.getItem(THEME_KEY);
      if (isTheme(stored)) return stored;
      var legacyKeys = [LEGACY_THEME_KEY, LANDING_THEME_KEY];
      for (var i = 0; i < legacyKeys.length; i++) {
        var legacy = localStorage.getItem(legacyKeys[i]);
        if (isTheme(legacy) && legacy !== "system") {
          try { localStorage.setItem(THEME_KEY, legacy); } catch (e) { /* ignore */ }
          return legacy;
        }
      }
    } catch (e) { /* localStorage unavailable */ }
    return "system";
  }

  var select = document.getElementById("themeSelect");

  function applyTheme(theme, persist, notify) {
    var next = isTheme(theme) ? theme : "system";
    var resolved = resolveTheme(next);
    document.documentElement.setAttribute("data-theme", resolved);
    document.documentElement.dataset.themePreference = next;
    if (persist) {
      try { localStorage.setItem(THEME_KEY, next); } catch (e) { /* ignore */ }
    }
    if (select && select.value !== next) select.value = next;
    if (notify) {
      try {
        window.dispatchEvent(new CustomEvent("strata:themechange", {
          detail: { preference: next, resolved: resolved }
        }));
      } catch (e) { /* CustomEvent unavailable */ }
    }
  }

  function syncStoredTheme() {
    applyTheme(readStoredTheme(), false, false);
  }

  var saved = readStoredTheme();
  applyTheme(saved, false, false);
  if (select) {
    select.value = saved;
    select.addEventListener("change", function () {
      applyTheme(select.value, true, true);
    });
  }

  window.addEventListener("storage", function (event) {
    if (!event.key || event.key === THEME_KEY || event.key === LEGACY_THEME_KEY || event.key === LANDING_THEME_KEY) {
      syncStoredTheme();
    }
  });
  window.addEventListener("strata:themechange", syncStoredTheme);

  // Keep the real dashboard consistent when it is embedded by the demo shell.
  window.addEventListener("message", function (event) {
    if (event.origin !== window.location.origin) return;
    var data = event.data;
    if (!data || data.type !== "strata-demo-theme" || !isTheme(data.theme)) return;
    applyTheme(data.theme, true, false);
  });

  try {
    var media = window.matchMedia("(prefers-color-scheme: light)");
    if (media.addEventListener) {
      media.addEventListener("change", function () {
        if (readStoredTheme() === "system") applyTheme("system", false, false);
      });
    }
  } catch (e) { /* matchMedia unavailable */ }
})();
</script>
<script>
(function () {
  "use strict";
  var TOKEN_KEY = "lb.control.token";
  var token = "";
  try { token = sessionStorage.getItem(TOKEN_KEY) || ""; } catch (e) { /* ignore */ }
  var samples = [];
  var lastOverview = null;
  var expanded = Object.create(null);
  var vpnEnabled = false;
  var vpnDnsHead = document.getElementById("lbVpnDnsHead");
  var routeBody = document.getElementById("lbRouteBody");
  var routeEmpty = document.getElementById("lbRouteEmpty");
  var routeWrap = document.getElementById("lbRouteWrap");
  var routeCount = document.getElementById("lbRouteCount");
  var filterCount = document.getElementById("lbFilterCount");
  var filterSearch = document.getElementById("lbFilterSearch");
  var filterAccount = document.getElementById("lbFilterAccount");
  var filterHealth = document.getElementById("lbFilterHealth");
  var notice = document.getElementById("lbNotice");
  var tokenBar = document.getElementById("lbTokenBar");
  var tokenInput = document.getElementById("lbTokenInput");
  var errorBox = document.getElementById("lbError");
  var planeState = document.getElementById("lbPlaneState");
  var kpiRoutes = document.getElementById("lbKpiRoutes");
  var kpiConnections = document.getElementById("lbKpiConnections");
  var kpiHealthy = document.getElementById("lbKpiHealthy");
  var kpiP95 = document.getElementById("lbKpiP95");
  var spark = document.getElementById("lbSpark");
  var sparkCopy = document.getElementById("lbSparkCopy");
  var flashBox = document.getElementById("lbFlash");
  var drainBody = document.getElementById("lbDrainBody");
  var drainEmpty = document.getElementById("lbDrainsEmpty");
  var drainWrap = document.getElementById("lbDrainsWrap");
  var drainStore = document.getElementById("lbDrainStore");
  var modal = document.getElementById("lbDrainModal");
  var modalTitle = document.getElementById("lbDrainTitle");
  var modalTarget = document.getElementById("lbDrainTarget");
  var modalReason = document.getElementById("lbDrainReason");
  var modalTTL = document.getElementById("lbDrainTTL");
  var modalCancel = document.getElementById("lbDrainCancel");
  var modalConfirm = document.getElementById("lbDrainConfirm");
  var userBox = document.getElementById("lbUser");
  var userName = document.getElementById("lbUserName");
  var userOut = document.getElementById("lbUserOut");
  var pendingDrain = null;
  var identity = null;
  var flashTimer = null;
  var pageTitle = document.getElementById("lbPageTitle");
  var contentTitle = document.getElementById("lbContentTitle");
  var sidebarState = document.getElementById("lbSidebarState");
  var upstreamsBody = document.getElementById("lbUpstreamsBody");
  var upstreamsEmpty = document.getElementById("lbUpstreamsEmpty");
  var upstreamsWrap = document.getElementById("lbUpstreamsWrap");
  var upstreamCount = document.getElementById("lbUpstreamCount");
  var connectionsBody = document.getElementById("lbConnectionsBody");
  var connectionsEmpty = document.getElementById("lbConnectionsEmpty");
  var connectionsWrap = document.getElementById("lbConnectionsWrap");
  var connectionCount = document.getElementById("lbConnectionCount");
  var breakersBody = document.getElementById("lbBreakersBody");
  var breakersEmpty = document.getElementById("lbBreakersEmpty");
  var breakersWrap = document.getElementById("lbBreakersWrap");
  var breakerCount = document.getElementById("lbBreakerCount");
  var VIEW_LABELS = { routes: "Routes", upstreams: "Upstreams", connections: "Connections", failover: "Failover" };

  function headers(json) {
    var h = { "Accept": "application/json" };
    if (json) h["Content-Type"] = "application/json";
    if (token) h["Authorization"] = "Bearer " + token;
    return h;
  }

  function setError(message) {
    if (!errorBox) return;
    if (!message) { errorBox.hidden = true; errorBox.textContent = ""; return; }
    errorBox.hidden = false;
    errorBox.textContent = message;
  }

  function setNotice(message, critical) {
    if (!notice) return;
    if (!message) { notice.hidden = true; notice.textContent = ""; notice.className = "lb-notice"; return; }
    notice.hidden = false;
    notice.textContent = message;
    notice.className = "lb-notice" + (critical ? " is-critical" : "");
  }

  function flash(message, critical) {
    if (!flashBox) return;
    flashBox.textContent = message;
    flashBox.className = "lb-flash" + (critical ? " is-critical" : "");
    flashBox.hidden = false;
    if (flashTimer) clearTimeout(flashTimer);
    flashTimer = setTimeout(function () {
      flashBox.hidden = true;
      flashBox.textContent = "";
    }, 6000);
  }

  function showToken() {
    if (tokenBar) tokenBar.hidden = false;
    if (planeState) planeState.textContent = "token required";
  }

  function fmt(n) {
    if (n === null || n === undefined || isNaN(n)) return "—";
    return Number(n).toLocaleString("en-US");
  }

  function esc(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function renderIdentity(user) {
    identity = user;
    if (!userBox || !userName) return;
    if (!user || !user.authenticated) {
      userBox.hidden = true;
      return;
    }
    userName.textContent = user.email || user.principal || "signed in";
    userName.title = [user.principal, user.email].concat(user.groups || []).filter(Boolean).join(" · ");
    userBox.hidden = false;
  }

  function loadIdentity() {
    fetch("/api/me", { headers: headers(), cache: "no-store" })
      .then(function (response) {
        if (!response.ok) return null;
        return response.json();
      })
      .then(renderIdentity)
      .catch(function () { renderIdentity(null); });
  }

  function drainRow(record) {
    var target = record.scope === "backend"
      ? esc(record.backend_ip) + ":" + esc(record.backend_port)
      : ":" + esc(record.external_port);
    var service = [record.service, record.account].filter(Boolean).map(esc).join(" · ");
    var expires = record.expires_at ? new Date(record.expires_at).toLocaleString() : "never";
    return '<tr>' +
      '<td><span class="s-badge">' + esc(String(record.scope || "route").toUpperCase()) + '</span></td>' +
      '<td><div class="lb-drain-target"><strong>' + target + '</strong><small>' + service + '</small></div></td>' +
      '<td>' + esc(record.actor || "—") + '</td>' +
      '<td>' + esc(expires) + '</td>' +
      '<td class="lb-drain-reason">' + esc(record.reason || "—") + '</td>' +
      '<td class="lb-drain-actions"><button type="button" data-drain-clear="' + esc(record.id) + '">Clear</button></td>' +
      '</tr>';
  }

  function renderDrains(data) {
    var persisted = !!(data && data.persisted);
    if (drainStore) {
      drainStore.textContent = persisted ? "durable · KVS" : "memory only";
      drainStore.className = "s-badge lb-store-badge" + (persisted ? "" : " is-memory");
    }
    var records = (data && data.drains) || [];
    if (!records.length) {
      if (drainWrap) drainWrap.hidden = true;
      if (drainEmpty) {
        drainEmpty.hidden = false;
        drainEmpty.textContent = persisted
          ? "No active operator drains."
          : "Memory-only drain store: drains are process-local and disappear on restart. Set LB_DRAIN_STORE=kvs for durable drains.";
      }
      return;
    }
    if (drainEmpty) drainEmpty.hidden = true;
    if (drainWrap) drainWrap.hidden = false;
    if (drainBody) drainBody.innerHTML = records.map(drainRow).join("");
  }

  function loadDrains() {
    fetch("/api/drains", { headers: headers(), cache: "no-store" })
      .then(function (response) {
        if (response.status === 401) {
          showToken();
          throw new Error("Bearer token required for drain state.");
        }
        if (!response.ok) throw new Error("Drain API returned " + response.status);
        return response.json();
      })
      .then(renderDrains)
      .catch(function (err) {
        if (!drainEmpty) return;
        drainWrap.hidden = true;
        drainEmpty.hidden = false;
        drainEmpty.textContent = "Could not load drain state: " + (err && err.message ? err.message : "unknown error");
      });
  }

  function openDrainDialog(port, backend) {
    if (!modal) return;
    pendingDrain = { port: port, backend: backend };
    var target = backend ? "backend " + backend.ip + ":" + backend.port + " on route :" + port : "route :" + port;
    if (modalTitle) modalTitle.textContent = "Drain " + target;
    if (modalTarget) modalTarget.textContent = backend
      ? "New connections to this backend will stop until it is restored."
      : "New connections to every backend on this route will stop until it is restored.";
    if (modalReason) modalReason.value = "";
    if (modalTTL) modalTTL.value = "24h";
    modal.hidden = false;
    if (modalReason) modalReason.focus();
  }

  function closeDrainDialog() {
    if (modal) modal.hidden = true;
    pendingDrain = null;
  }

  function applyControl(port, action, backend, body) {
    var path = backend
      ? "/api/routes/" + encodeURIComponent(port) + "/backends/" + encodeURIComponent(backend.ip) + "/" + encodeURIComponent(backend.port) + "/" + action
      : "/api/routes/" + encodeURIComponent(port) + "/" + action;
    var options = { method: "POST", headers: headers(!!body), cache: "no-store" };
    if (body) options.body = JSON.stringify(body);
    fetch(path, options)
      .then(function (response) {
        if (response.status === 401) { showToken(); throw new Error("Bearer token required for control."); }
        if (!response.ok) {
          return response.json().then(function (payload) { throw new Error(payload.error || "Control failed"); });
        }
        return response.json().catch(function () { return {}; });
      })
      .then(function (result) {
        var persisted = result && result.persisted;
        if (action === "drain" && persisted === false) {
          flash("Drain applied in memory only. Set LB_DRAIN_STORE=kvs for durable drains.", true);
        } else {
          flash((action === "drain" ? "Drain" : "Restore") + " applied" + (persisted ? " and persisted in KVS." : "."), false);
        }
        loadAll();
      })
      .catch(function (err) {
        setError(err && err.message ? err.message : "Control failed");
        flash(err && err.message ? err.message : "Control failed", true);
      });
  }

  function control(port, action, backend) {
    var label = (backend ? "backend " + backend.ip + ":" + backend.port + " on " : "") + "route :" + port;
    if (action === "drain") {
      openDrainDialog(port, backend);
      return;
    }
    if (!confirm("Restore " + label + "?")) return;
    applyControl(port, action, backend, null);
  }

  function healthClass(health) {
    var value = String(health || "unknown").toLowerCase();
    if (value === "healthy") return "is-healthy";
    if (value === "degraded" || value === "draining") return "is-degraded";
    if (value === "down" || value === "unhealthy") return "is-down";
    return "is-unknown";
  }

  function backendAttached(backends) {
    return (backends || []).some(function (b) { return b.state && b.state !== "unknown"; });
  }

  function backendMarkup(backends) {
    if (!backends || !backends.length) return '<span class="lb-backend-state">no backends</span>';
    return backends.map(function (b) {
      var cls = b.state === "active" ? "is-active" : b.state === "draining" ? "is-draining" : b.state === "unhealthy" ? "is-unhealthy" : "";
      var drained = b.operator_drained ? " · drained" : "";
      return '<span>' + esc(b.target_ip) + ':' + b.target_port +
        ' <span class="lb-backend-state ' + cls + '">' + esc(b.state || "unknown") + drained + '</span></span>';
    }).join("");
  }

  function copyText(value) {
    function done() { flash("Copied " + value, false); }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(done).catch(function () { fallbackCopy(value, done); });
      return;
    }
    fallbackCopy(value, done);
  }

  function fallbackCopy(value, done) {
    var area = document.createElement("textarea");
    area.value = value;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try { document.execCommand("copy"); done(); } catch (e) { flash("Copy failed", true); }
    document.body.removeChild(area);
  }

  function listenerCell(route) {
    var port = ":" + route.external_port;
    var host = (window.location && window.location.hostname) || "localhost";
    var protocol = String(route.protocol || "tcp").toLowerCase();
    var address = host + port;
    if (protocol === "http") {
      var scheme = route.tls ? "https" : "http";
      var url = scheme + "://" + address;
      return '<td><a class="lb-listener-link" href="' + esc(url) + '" target="_blank" rel="noopener noreferrer" title="Open ' + esc(url) + ' in a new tab. The port must be reachable from this browser.">' + esc(port) + ' ↗</a></td>';
    }
    return '<td><code>' + esc(port) + '</code> <button type="button" class="lb-copy" data-copy="' + esc(address) + '" title="Copy address. gRPC/TCP listeners are not browser-addressable.">Copy</button></td>';
  }

  function renderSpark() {
    if (!spark || samples.length === 0) return;
    var width = 320, height = 48;
    var min = Math.min.apply(null, samples);
    var max = Math.max.apply(null, samples);
    var span = max - min || 1;
    var step = width / Math.max(1, samples.length - 1);
    var points = samples.map(function (value, index) {
      var x = index * step;
      var y = height - 6 - ((value - min) / span) * (height - 14);
      return (index ? "L" : "M") + x.toFixed(1) + " " + y.toFixed(1);
    }).join(" ");
    spark.innerHTML = '<path d="' + points + '" fill="none" stroke="var(--strata-accent)" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"></path>';
    if (sparkCopy) sparkCopy.textContent = samples[samples.length - 1] + " active connections";
  }

  function populateAccounts(routes) {
    if (!filterAccount) return;
    var selected = filterAccount.value;
    var accounts = {};
    routes.forEach(function (route) { accounts[route.account || "default"] = true; });
    var names = Object.keys(accounts).sort();
    filterAccount.innerHTML = '<option value="">All accounts</option>' + names.map(function (name) {
      return '<option value="' + esc(name) + '">' + esc(name) + '</option>';
    }).join("");
    if (selected && accounts[selected]) filterAccount.value = selected;
  }

  function routeMatches(route) {
    var search = (filterSearch && filterSearch.value || "").trim().toLowerCase();
    var account = filterAccount && filterAccount.value || "";
    var health = filterHealth && filterHealth.value || "";
    if (account && (route.account || "default") !== account) return false;
    if (health && (route.health || "unknown") !== health) return false;
    if (!search) return true;
    var haystack = [route.external_port, route.service_name, route.account, route.protocol, route.health]
      .concat(route.vpn_hostnames || [])
      .concat((route.backends || []).map(function (b) { return b.target_ip + ":" + b.target_port + " " + b.state; }))
      .join(" ").toLowerCase();
    return haystack.indexOf(search) !== -1;
  }

  function backendRow(route, backend) {
    var attached = backend.state && backend.state !== "unknown";
    var drained = !!backend.operator_drained;
    var routeDrained = !!route.operator_drained;
    var action = drained ? "restore" : "drain";
    var label = routeDrained && drained ? "Route drained" : drained ? "Restore" : "Drain";
    var disabled = !attached || (routeDrained && drained);
    var stateCls = backend.state === "active" ? "is-active" : backend.state === "draining" ? "is-draining" : backend.state === "unhealthy" ? "is-unhealthy" : "";
    return '<tr>' +
      '<td><code>' + esc(backend.target_ip) + ':' + backend.target_port + '</code></td>' +
      '<td><span class="lb-backend-state ' + stateCls + '">' + esc(backend.state || "unknown") + (drained ? " · drained" : "") + '</span></td>' +
      '<td>' + fmt(backend.active_connections || 0) + '</td>' +
      '<td>' + fmt(backend.consecutive_failures || 0) + '</td>' +
      '<td class="lb-backend-actions"><button type="button" data-backend-action="' + action + '" data-port="' + route.external_port + '" data-ip="' + esc(backend.target_ip) + '" data-backend-port="' + backend.target_port + '"' + (disabled ? " disabled" : "") + ' title="' + (disabled && routeDrained ? "Restore the route to re-enable this backend" : "") + '">' + label + '</button></td>' +
      '</tr>';
  }

  function vpnDnsCell(route) {
    if (!vpnEnabled) return "";
    var names = route.vpn_hostnames || [];
    var content = names.length
      ? names.map(function (name) {
          return '<span class="lb-vpn-name"><code>' + esc(name) + '</code><button type="button" class="lb-copy" data-copy="' + esc(name) + '" title="Copy VPN DNS name">Copy</button></span>';
        }).join("")
      : '<span class="lb-backend-state">—</span>';
    return '<td class="lb-vpn-cell"><div class="lb-vpn-names">' + content + '</div></td>';
  }

  function routeDetail(route) {
    var backends = route.backends || [];
    return '<tr class="lb-route-detail"><td colspan="' + (vpnEnabled ? 8 : 7) + '">' +
      '<div class="lb-route-detail__head"><strong>Backends for :' + route.external_port + '</strong><span>' + esc(route.service_name) + ' · ' + esc(route.account || "default") + '</span></div>' +
      '<table class="lb-backend-table"><thead><tr><th>Target</th><th>State</th><th>Connections</th><th>Failures</th><th></th></tr></thead><tbody>' +
      (backends.length ? backends.map(function (b) { return backendRow(route, b); }).join("") : '<tr><td colspan="5">No backends registered.</td></tr>') +
      '</tbody></table></td></tr>';
  }

  function routeRow(route) {
    var backends = route.backends || [];
    var attached = backendAttached(backends);
    var drained = !!route.operator_drained || (backends.length > 0 && backends.every(function (b) { return b.operator_drained; }));
    var action = drained ? "restore" : "drain";
    var label = drained ? "Restore" : "Drain";
    var isOpen = !!expanded[route.external_port];
    var row = '<tr data-route-row="' + route.external_port + '">' +
      listenerCell(route) +
      vpnDnsCell(route) +
      '<td><div class="lb-route-service"><strong>' + esc(route.service_name) + '</strong><small>' + esc(route.account || "default") + '</small></div></td>' +
      '<td><span class="s-badge">' + esc(String(route.protocol || "tcp").toUpperCase()) + '</span></td>' +
      '<td><span class="lb-health ' + healthClass(route.health) + '">' + esc(route.health || "unknown") + '</span></td>' +
      '<td>' + fmt(route.active_connections || 0) + '</td>' +
      '<td><div class="lb-route-backends">' + backendMarkup(backends) + '</div></td>' +
      '<td><div class="lb-route-actions">' +
      '<button type="button" data-route-details="' + route.external_port + '">' + (isOpen ? "Hide" : "Details") + '</button>' +
      '<button type="button" data-route-action="' + action + '" data-port="' + route.external_port + '"' + (attached ? "" : " disabled") + '>' + label + '</button>' +
      '</div></td></tr>';
    return row + (isOpen ? routeDetail(route) : "");
  }

  function renderTable() {
    var routes = (lastOverview && lastOverview.routes) || [];
    var filtered = routes.filter(routeMatches);
    if (routeCount) routeCount.textContent = filtered.length + (filtered.length === 1 ? " route" : " routes");
    if (filterCount) filterCount.textContent = routes.length + " total";
    if (!routes.length) {
      if (routeWrap) routeWrap.hidden = true;
      if (routeEmpty) { routeEmpty.hidden = false; routeEmpty.textContent = "No routes registered yet. Annotate a Kubernetes Service with guardian.intent/expose=true or seed LB_BOOTSTRAP."; }
      return;
    }
    if (!filtered.length) {
      if (routeWrap) routeWrap.hidden = true;
      if (routeEmpty) { routeEmpty.hidden = false; routeEmpty.textContent = "No routes match the current filters."; }
      return;
    }
    if (routeWrap) routeWrap.hidden = false;
    if (routeEmpty) routeEmpty.hidden = true;
    if (routeBody) routeBody.innerHTML = filtered.map(routeRow).join("");
  }

  function showView(name) {
    if (!VIEW_LABELS[name]) name = "routes";
    var views = document.querySelectorAll(".lb-view");
    for (var i = 0; i < views.length; i++) {
      var view = views[i];
      var active = view.getAttribute("data-lb-view") === name;
      view.hidden = !active;
      view.classList.toggle("is-active", active);
    }
    var navs = document.querySelectorAll(".s-nav-item[data-lb-view]");
    for (var j = 0; j < navs.length; j++) {
      var activeNav = navs[j].getAttribute("data-lb-view") === name;
      navs[j].classList.toggle("is-active", activeNav);
      if (activeNav) navs[j].setAttribute("aria-current", "page"); else navs[j].removeAttribute("aria-current");
    }
    if (pageTitle) pageTitle.textContent = VIEW_LABELS[name];
    if (contentTitle) contentTitle.textContent = VIEW_LABELS[name];
    document.title = "LB Edge — " + VIEW_LABELS[name];
  }

  var viewButtons = document.querySelectorAll(".s-nav-item[data-lb-view]");
  for (var vb = 0; vb < viewButtons.length; vb++) {
    viewButtons[vb].addEventListener("click", function () { showView(this.getAttribute("data-lb-view")); });
  }

  var sidebarToggle = document.getElementById("lbSidebarToggle");
  var sidebar = document.querySelector(".s-sidebar");
  if (sidebarToggle && sidebar) {
    sidebarToggle.addEventListener("click", function () { sidebar.classList.toggle("is-open"); });
  }

  function backendStateClass(state) {
    return state === "active" ? "is-active" : state === "draining" ? "is-draining" : state === "unhealthy" ? "is-unhealthy" : "";
  }

  function backendAction(route, backend) {
    var attached = backend.state && backend.state !== "unknown";
    var drained = !!backend.operator_drained;
    var routeDrained = !!route.operator_drained;
    var action = drained ? "restore" : "drain";
    var label = routeDrained && drained ? "Route drained" : drained ? "Restore" : "Drain";
    var disabled = !attached || (routeDrained && drained);
    return { action: action, label: label, disabled: disabled };
  }

  function renderUpstreams(data) {
    if (!upstreamsBody) return;
    var rows = [];
    (data.routes || []).forEach(function (route) {
      (route.backends || []).forEach(function (backend) {
        var act = backendAction(route, backend);
        rows.push('<tr>' +
          '<td><code>' + esc(backend.target_ip) + ':' + backend.target_port + '</code></td>' +
          '<td><code>:' + route.external_port + '</code></td>' +
          '<td>' + esc(route.service_name) + ' <small>' + esc(route.account || "default") + '</small></td>' +
          '<td><span class="lb-backend-state ' + backendStateClass(backend.state) + '">' + esc(backend.state || "unknown") + (backend.operator_drained ? " · drained" : "") + '</span></td>' +
          '<td>' + fmt(backend.active_connections || 0) + '</td>' +
          '<td>' + fmt(backend.consecutive_failures || 0) + '</td>' +
          '<td><button type="button" data-upstream-action="' + act.action + '" data-port="' + route.external_port + '" data-ip="' + esc(backend.target_ip) + '" data-backend-port="' + backend.target_port + '"' + (act.disabled ? " disabled" : "") + '>' + act.label + '</button></td>' +
          '</tr>');
      });
    });
    if (upstreamCount) upstreamCount.textContent = rows.length + (rows.length === 1 ? " upstream" : " upstreams");
    if (!rows.length) {
      if (upstreamsWrap) upstreamsWrap.hidden = true;
      if (upstreamsEmpty) { upstreamsEmpty.hidden = false; upstreamsEmpty.textContent = "No upstreams registered."; }
      return;
    }
    if (upstreamsWrap) upstreamsWrap.hidden = false;
    if (upstreamsEmpty) upstreamsEmpty.hidden = true;
    upstreamsBody.innerHTML = rows.join("");
  }

  function renderConnections(data) {
    if (!connectionsBody) return;
    var rows = [];
    (data.routes || []).forEach(function (route) {
      (route.backends || []).forEach(function (backend) {
        rows.push('<tr>' +
          '<td><code>:' + route.external_port + '</code></td>' +
          '<td>' + esc(route.service_name) + '</td>' +
          '<td><code>' + esc(backend.target_ip) + ':' + backend.target_port + '</code></td>' +
          '<td><span class="lb-backend-state ' + backendStateClass(backend.state) + '">' + esc(backend.state || "unknown") + '</span></td>' +
          '<td>' + fmt(backend.active_connections || 0) + '</td>' +
          '</tr>');
      });
    });
    if (connectionCount) connectionCount.textContent = fmt(data.active_connections || 0) + " active";
    if (!rows.length) {
      if (connectionsWrap) connectionsWrap.hidden = true;
      if (connectionsEmpty) { connectionsEmpty.hidden = false; connectionsEmpty.textContent = "No backends registered."; }
      return;
    }
    if (connectionsWrap) connectionsWrap.hidden = false;
    if (connectionsEmpty) connectionsEmpty.hidden = true;
    connectionsBody.innerHTML = rows.join("");
  }

  function renderFailover(data) {
    if (!breakersBody) return;
    var rows = [];
    (data.routes || []).forEach(function (route) {
      (route.backends || []).forEach(function (backend) {
        rows.push('<tr>' +
          '<td><code>' + esc(backend.target_ip) + ':' + backend.target_port + '</code></td>' +
          '<td><code>:' + route.external_port + '</code></td>' +
          '<td><span class="lb-backend-state ' + backendStateClass(backend.state) + '">' + esc(backend.state || "unknown") + '</span></td>' +
          '<td>' + fmt(backend.consecutive_failures || 0) + ' / 3</td>' +
          '<td>' + fmt(backend.active_connections || 0) + '</td>' +
          '</tr>');
      });
    });
    if (breakerCount) breakerCount.textContent = rows.length + (rows.length === 1 ? " breaker" : " breakers");
    if (!rows.length) {
      if (breakersWrap) breakersWrap.hidden = true;
      if (breakersEmpty) { breakersEmpty.hidden = false; breakersEmpty.textContent = "No backends registered."; }
      return;
    }
    if (breakersWrap) breakersWrap.hidden = false;
    if (breakersEmpty) breakersEmpty.hidden = true;
    breakersBody.innerHTML = rows.join("");
  }

  function render(data) {
    setError("");
    if (tokenBar) tokenBar.hidden = true;
    lastOverview = data;
    vpnEnabled = !!data.vpn_enabled;
    if (vpnDnsHead) {
      vpnDnsHead.hidden = !vpnEnabled;
      vpnDnsHead.title = vpnEnabled && data.vpn_dns_suffix ? "VPN MeshDNS names (*." + data.vpn_dns_suffix + ")" : "";
    }
    var routes = data.routes || [];
    if (kpiRoutes) kpiRoutes.textContent = fmt(routes.length);
    if (kpiConnections) kpiConnections.textContent = fmt(data.active_connections || 0);
    if (kpiHealthy) kpiHealthy.textContent = fmt(data.healthy_backends || 0) + " / " + fmt(data.total_backends || 0);
    if (kpiP95) kpiP95.textContent = data.p95_dial_ms ? Number(data.p95_dial_ms).toFixed(1) + " ms" : "—";
    if (planeState) {
      var attached = routes.some(function (route) { return backendAttached(route.backends); });
      planeState.textContent = routes.length === 0 ? "no routes" : attached ? "data plane attached" : "registry only";
    }
    if (!routes.length) {
      setNotice("", false);
    } else if (!routes.some(function (route) { return backendAttached(route.backends); })) {
      setNotice("Registry-only mode: no data plane is attached, so health and connection statistics are unavailable. Drain and restore are disabled.", false);
    } else if ((data.healthy_backends || 0) === 0) {
      setNotice("No healthy upstreams across the visible routes. Inspect backend state before sending traffic.", true);
    } else if (routes.length > 0 && routes.every(function (route) { return route.health === "draining"; })) {
      setNotice("Every visible route is operator-drained. Restore a route to return it to rotation.", false);
    } else {
      setNotice("", false);
    }
    populateAccounts(routes);
    renderTable();
    renderUpstreams(data);
    renderConnections(data);
    renderFailover(data);
    if (sidebarState) sidebarState.textContent = planeState ? planeState.textContent : "—";
    samples.push(Number(data.active_connections || 0));
    if (samples.length > 30) samples.shift();
    renderSpark();
  }

  function load() {
    fetch("/api/overview", { headers: headers(), cache: "no-store" })
      .then(function (response) {
        if (response.status === 401) {
          showToken();
          throw new Error("Bearer token required for registry data.");
        }
        if (!response.ok) throw new Error("Registry API returned " + response.status);
        return response.json();
      })
      .then(render)
      .catch(function (err) { setError(err && err.message ? err.message : "Failed to load route state"); });
  }

  function loadAll() {
    load();
    loadDrains();
  }

  if (upstreamsBody) {
    upstreamsBody.addEventListener("click", function (event) {
      var target = event.target;
      if (!target || !target.closest) return;
      var button = target.closest("[data-upstream-action]");
      if (!button) return;
      control(button.dataset.port, button.dataset.upstreamAction, {
        ip: button.dataset.ip,
        port: Number(button.dataset.backendPort)
      });
    });
  }

  if (routeBody) {
    routeBody.addEventListener("click", function (event) {
      var target = event.target;
      if (!target || !target.closest) return;
      var details = target.closest("[data-route-details]");
      if (details) {
        var port = details.dataset.routeDetails;
        expanded[port] = !expanded[port];
        renderTable();
        return;
      }
      var copyButton = target.closest("[data-copy]");
      if (copyButton) { copyText(copyButton.dataset.copy); return; }
      var routeButton = target.closest("[data-route-action]");
      if (routeButton) { control(routeButton.dataset.port, routeButton.dataset.routeAction, null); return; }
      var backendButton = target.closest("[data-backend-action]");
      if (backendButton) {
        control(backendButton.dataset.port, backendButton.dataset.backendAction, {
          ip: backendButton.dataset.ip,
          port: backendButton.dataset.backendPort,
        });
      }
    });
  }
  if (drainBody) drainBody.addEventListener("click", function (event) {
    var button = event.target && event.target.closest ? event.target.closest("[data-drain-clear]") : null;
    if (!button) return;
    if (!confirm("Clear this drain and restore the target?")) return;
    fetch("/api/drains/" + encodeURIComponent(button.dataset.drainClear), {
      method: "DELETE", headers: headers(), cache: "no-store"
    }).then(function (response) {
      if (response.status === 401) { showToken(); throw new Error("Bearer token required for control."); }
      if (!response.ok) return response.json().then(function (body) { throw new Error(body.error || "Clear drain failed"); });
      flash("Drain cleared.", false);
      loadAll();
    }).catch(function (err) {
      setError(err && err.message ? err.message : "Clear drain failed");
      flash(err && err.message ? err.message : "Clear drain failed", true);
    });
  });
  if (userOut) userOut.addEventListener("click", function () {
    try { sessionStorage.removeItem(TOKEN_KEY); } catch (e) { /* ignore */ }
    token = "";
    if (identity && identity.auth === "oidc") {
      location.href = "/auth/logout";
      return;
    }
    location.reload();
  });
  if (modalCancel) modalCancel.addEventListener("click", closeDrainDialog);
  if (modal) modal.addEventListener("click", function (event) {
    if (event.target === modal) closeDrainDialog();
  });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && modal && !modal.hidden) closeDrainDialog();
  });
  if (modalConfirm) modalConfirm.addEventListener("click", function () {
    if (!pendingDrain) return;
    var pending = pendingDrain;
    var body = {
      reason: modalReason ? modalReason.value.trim() : "",
      ttl: modalTTL && modalTTL.value.trim() ? modalTTL.value.trim() : "24h",
    };
    closeDrainDialog();
    applyControl(pending.port, "drain", pending.backend, body);
  });
  if (filterSearch) filterSearch.addEventListener("input", renderTable);
  if (filterAccount) filterAccount.addEventListener("change", renderTable);
  if (filterHealth) filterHealth.addEventListener("change", renderTable);

  var refresh = document.getElementById("lbRefresh");
  if (refresh) refresh.addEventListener("click", loadAll);
  var save = document.getElementById("lbTokenSave");
  if (save) save.addEventListener("click", function () {
    token = tokenInput ? tokenInput.value.trim() : "";
    try { sessionStorage.setItem(TOKEN_KEY, token); } catch (e) { /* ignore */ }
    if (tokenBar) tokenBar.hidden = true;
    loadAll();
    loadIdentity();
  });
  if (tokenInput) tokenInput.addEventListener("keydown", function (event) {
    if (event.key === "Enter" && save) save.click();
  });

  loadAll();
  loadIdentity();
  window.setInterval(function () { if (!document.hidden) loadAll(); }, 5000);
})();
</script>
</body>
</html>`

func renderUI(w http.ResponseWriter, groups []uiGroup) error {
	_ = groups // the shell is data-free; all data is fetched from /api/overview
	if _, err := fmt.Fprint(w, uiHead, tokensCSS, "</style>\n<style>\n", uiCSS, "</style>\n<style>\n", uiLocalCSS, uiBodyStart); err != nil {
		return err
	}

	if _, err := fmt.Fprint(w, `<div class="s-page-header">
  <div class="s-page-header__copy">
    <p class="s-eyebrow">Edge registry</p>
    <h1 class="s-title" id="lbContentTitle">Routes</h1>
    <p class="s-subtitle">L4 routes registered with LB Edge. Data and control require SSO or a registry bearer token when configured.</p>
  </div>
  <div class="s-actions">
  </div>
</div>

<div class="lb-ops">
  <div class="lb-ops-head">
    <div>
      <h2>Operations</h2>
      <p>Live route state from the data plane. Drain and restore are operator actions.</p>
    </div>
    <div class="lb-toolbar">
      <span class="s-badge" id="lbPlaneState">connecting…</span>
      <button class="s-btn s-btn-secondary" type="button" id="lbRefresh">Refresh data</button>
    </div>
  </div>
  <div class="lb-tokenbar" id="lbTokenBar" hidden>
    <span>Sign in with SSO, or use a service token for automation.</span>
    <a class="s-btn s-btn-primary" href="/auth/login">Sign in with SSO</a>
    <input id="lbTokenInput" type="password" autocomplete="off" spellcheck="false" placeholder="Service token" aria-label="Service token">
    <button class="s-btn s-btn-secondary" type="button" id="lbTokenSave">Use token</button>
  </div>
  <div class="lb-error" id="lbError" hidden></div>
  <div class="lb-flash" id="lbFlash" hidden role="status" aria-live="polite"></div>
  <div class="lb-kpis">
    <div class="lb-kpi"><span class="lb-kpi__label">Routes</span><span class="lb-kpi__value" id="lbKpiRoutes">—</span><span class="lb-kpi__sub">TCP listeners</span></div>
    <div class="lb-kpi"><span class="lb-kpi__label">Active connections</span><span class="lb-kpi__value" id="lbKpiConnections">—</span><span class="lb-kpi__sub">current data plane</span></div>
    <div class="lb-kpi"><span class="lb-kpi__label">Healthy upstreams</span><span class="lb-kpi__value" id="lbKpiHealthy">—</span><span class="lb-kpi__sub">active backends</span></div>
    <div class="lb-kpi"><span class="lb-kpi__label">p95 connect</span><span class="lb-kpi__value" id="lbKpiP95">—</span><span class="lb-kpi__sub">recent dials</span></div>
  </div>
  <div class="lb-notice" id="lbNotice" hidden></div>

  <div class="lb-view is-active" data-lb-view="routes">
    <div class="lb-filterbar">
      <input class="lb-filter-input" id="lbFilterSearch" type="search" placeholder="Filter service, port, backend…" aria-label="Filter routes">
      <select class="lb-select" id="lbFilterAccount" aria-label="Filter by account"><option value="">All accounts</option></select>
      <select class="lb-select" id="lbFilterHealth" aria-label="Filter by health">
        <option value="">All health</option>
        <option value="healthy">Healthy</option>
        <option value="degraded">Degraded</option>
        <option value="draining">Draining</option>
        <option value="down">Down</option>
        <option value="unknown">Unknown</option>
      </select>
      <span class="lb-filter-count" id="lbFilterCount">—</span>
    </div>
    <div class="s-card lb-route-card">
      <div class="lb-route-card__head">
        <h3>Route table</h3>
        <span class="s-badge" id="lbRouteCount">—</span>
      </div>
      <div class="lb-route-empty" id="lbRouteEmpty">Loading route state…</div>
      <div class="lb-route-table-wrap" id="lbRouteWrap" hidden>
        <table class="lb-route-table">
          <thead><tr><th>Listener</th><th id="lbVpnDnsHead" hidden>VPN DNS</th><th>Service</th><th>Protocol</th><th>Health</th><th>Connections</th><th>Backends</th><th></th></tr></thead>
          <tbody id="lbRouteBody"></tbody>
        </table>
      </div>
    </div>
    <div class="lb-info-grid">
      <article class="s-card lb-info-card">
        <h4>Drain &amp; restore</h4>
        <p>Draining stops new connections to a route or backend for the chosen TTL while existing connections close gracefully. Restoring returns it to rotation immediately.</p>
      </article>
      <article class="s-card lb-info-card">
        <h4>Health &amp; failover</h4>
        <p>Three consecutive dial failures trip the passive breaker. Health checks sync from Kubernetes Endpoints every 2 seconds; use Upstreams and Failover for per-backend detail.</p>
      </article>
      <article class="s-card lb-info-card">
        <h4>Control-plane flow</h4>
        <p>Guardian publishes route intents, LB-Edge registers listeners on demand, Doctor scrapes Prometheus metrics, and every drain is an auditable operator action.</p>
      </article>
    </div>
  </div>

  <div class="lb-view" data-lb-view="upstreams" hidden>
    <div class="s-card lb-route-card">
      <div class="lb-route-card__head">
        <h3>Upstreams</h3>
        <span class="s-badge" id="lbUpstreamCount">—</span>
      </div>
      <div class="lb-route-empty" id="lbUpstreamsEmpty">Loading upstream state…</div>
      <div class="lb-route-table-wrap" id="lbUpstreamsWrap" hidden>
        <table class="lb-route-table">
          <thead><tr><th>Upstream</th><th>Route</th><th>Service</th><th>State</th><th>Connections</th><th>Failures</th><th></th></tr></thead>
          <tbody id="lbUpstreamsBody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="lb-view" data-lb-view="connections" hidden>
    <div class="s-card lb-route-card">
      <div class="lb-route-card__head">
        <h3>Active connections</h3>
        <span class="s-badge" id="lbConnectionCount">—</span>
      </div>
      <div class="lb-route-empty" id="lbConnectionsEmpty">Loading connection state…</div>
      <div class="lb-route-table-wrap" id="lbConnectionsWrap" hidden>
        <table class="lb-route-table">
          <thead><tr><th>Route</th><th>Service</th><th>Upstream</th><th>State</th><th>Connections</th></tr></thead>
          <tbody id="lbConnectionsBody"></tbody>
        </table>
      </div>
    </div>
    <div class="lb-spark-card">
      <div class="lb-spark-copy"><strong>Live connections</strong><span id="lbSparkCopy">waiting for samples</span></div>
      <svg class="lb-spark" id="lbSpark" viewBox="0 0 320 48" role="img" aria-label="Active connection history"></svg>
    </div>
  </div>

  <div class="lb-view" data-lb-view="failover" hidden>
    <div class="s-card lb-route-card">
      <div class="lb-route-card__head">
        <h3>Breaker state</h3>
        <span class="s-badge" id="lbBreakerCount">—</span>
      </div>
      <div class="lb-route-empty" id="lbBreakersEmpty">Loading breaker state…</div>
      <div class="lb-route-table-wrap" id="lbBreakersWrap" hidden>
        <table class="lb-route-table">
          <thead><tr><th>Upstream</th><th>Route</th><th>State</th><th>Consecutive failures</th><th>Connections</th></tr></thead>
          <tbody id="lbBreakersBody"></tbody>
        </table>
      </div>
    </div>
    <div class="s-card lb-drains-card">
      <div class="lb-route-card__head">
        <h3>Operator drains</h3>
        <span class="s-badge lb-store-badge" id="lbDrainStore">—</span>
      </div>
      <div class="lb-route-empty" id="lbDrainsEmpty">Loading drain state…</div>
      <div class="lb-route-table-wrap" id="lbDrainsWrap" hidden>
        <table class="lb-route-table">
          <thead><tr><th>Scope</th><th>Target</th><th>Actor</th><th>Expires</th><th>Reason</th><th></th></tr></thead>
          <tbody id="lbDrainBody"></tbody>
        </table>
      </div>
    </div>
  </div>
</div>
<div class="lb-modal" id="lbDrainModal" hidden>
  <div class="lb-modal__panel" role="dialog" aria-modal="true" aria-labelledby="lbDrainTitle">
    <h3 id="lbDrainTitle">Drain route</h3>
    <p class="lb-modal__target" id="lbDrainTarget"></p>
    <label class="lb-field" for="lbDrainReason">Reason<input id="lbDrainReason" type="text" maxlength="512" placeholder="maintenance window" autocomplete="off"></label>
    <label class="lb-field" for="lbDrainTTL">Duration<input id="lbDrainTTL" type="text" list="lbDrainTTLOptions" value="24h" spellcheck="false" autocomplete="off"><datalist id="lbDrainTTLOptions"><option value="1h">1 hour</option><option value="6h">6 hours</option><option value="24h">24 hours</option><option value="168h">7 days</option><option value="0">No expiry</option></datalist></label>
    <p class="lb-modal__hint">Use <code>0</code> or <code>never</code> for an indefinite drain. The default is 24h.</p>
    <div class="lb-modal__actions">
      <button class="s-btn s-btn-secondary" type="button" id="lbDrainCancel">Cancel</button>
      <button class="s-btn s-btn-primary" type="button" id="lbDrainConfirm">Drain</button>
    </div>
  </div>
</div>`); err != nil {
		return err
	}

	_, err := fmt.Fprint(w, uiTail)
	return err
}

func htmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&#34;")
	return s
}
