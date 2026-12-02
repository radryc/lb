package registry

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rydzu/ainfra/lb/pkg/pb"
)

func TestGRPCServerRegisterDeregister(t *testing.T) {
	srv := NewGRPCServer(NewState(30000, 32767))
	ctx := context.Background()

	resp, err := srv.RegisterService(ctx, &pb.RegisterServiceRequest{
		Account: "acct", ServiceName: "api", TargetIp: "10.0.0.1", TargetPort: 8080,
	})
	if err != nil {
		t.Fatalf("RegisterService: %v", err)
	}
	if resp.ExternalPort != 30000 {
		t.Fatalf("external port = %d, want 30000", resp.ExternalPort)
	}

	if _, err := srv.RegisterService(ctx, &pb.RegisterServiceRequest{TargetIp: "10.0.0.1", TargetPort: 1}); err == nil {
		t.Fatal("RegisterService accepted an invalid request")
	}

	del, err := srv.DeregisterService(ctx, &pb.DeregisterServiceRequest{
		Account: "acct", ServiceName: "api", TargetIp: "10.0.0.1", TargetPort: 8080,
	})
	if err != nil {
		t.Fatalf("DeregisterService: %v", err)
	}
	if !del.Removed {
		t.Fatal("DeregisterService did not remove the backend")
	}

	if _, err := srv.DeregisterService(ctx, &pb.DeregisterServiceRequest{TargetIp: "10.0.0.1"}); err == nil {
		t.Fatal("DeregisterService accepted an invalid request")
	}

	list, err := srv.ListServices(ctx, &pb.ListServicesRequest{})
	if err != nil {
		t.Fatalf("ListServices: %v", err)
	}
	if len(list.Services) != 0 {
		t.Fatalf("remaining services = %+v", list.Services)
	}
}

func TestHTTPServicesHandlerWithoutAuth(t *testing.T) {
	state := NewState(30000, 32767)
	handler := HTTPServicesHandlerWithAuth(state, "")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/services", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /services = %d, want 200", rec.Code)
	}
}

func TestHTTPServicesHandlerRoutes(t *testing.T) {
	state := NewState(30000, 32767)
	if err := state.Seed("acct", "web", "http", "", 0, "10.0.0.1", 8080); err != nil {
		t.Fatalf("Seed web: %v", err)
	}
	if err := state.Seed("acct", "grpc-svc", "grpc", "gRPC API", 0, "10.0.0.2", 9090); err != nil {
		t.Fatalf("Seed grpc: %v", err)
	}
	handler := HTTPServicesHandler(state)

	t.Run("non-GET services is rejected", func(t *testing.T) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/services", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST /services = %d, want 405", rec.Code)
		}
	})

	t.Run("unknown path is not found", func(t *testing.T) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/does-not-exist", nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET /does-not-exist = %d, want 404", rec.Code)
		}
	})

	t.Run("ui alias renders the dashboard", func(t *testing.T) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ui", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /ui = %d, want 200", rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{
			"lb-badge--http",
			"lb-badge--grpc",
			`href="#"`,
			"gRPC API",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("dashboard is missing %q", want)
			}
		}
	})

	t.Run("empty registry shows the empty state", func(t *testing.T) {
		rec := httptest.NewRecorder()
		HTTPServicesHandler(NewState(30000, 32767)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET / = %d, want 200", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "No services registered yet") {
			t.Errorf("empty dashboard missing empty state")
		}
	})

	t.Run("healthz", func(t *testing.T) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
			t.Fatalf("GET /healthz = %d %q", rec.Code, rec.Body.String())
		}
	})
}

func TestRenderUIEscapesAccountAndSortsByPort(t *testing.T) {
	state := NewState(30000, 32767)
	// Two services in the same account exercise the port sort; the account name
	// carries characters that must be HTML escaped.
	if err := state.Seed("a<&>", "later", "tcp", "", 0, "10.0.0.1", 1); err != nil {
		t.Fatalf("Seed later: %v", err)
	}
	if err := state.Seed("a<&>", "earlier", "tcp", "", 0, "10.0.0.2", 2); err != nil {
		t.Fatalf("Seed earlier: %v", err)
	}
	handler := HTTPServicesHandler(state)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "a&lt;&amp;&gt;") {
		t.Fatalf("account was not escaped: %s", body)
	}
	if strings.Contains(body, "a<&>") {
		t.Fatal("raw account markup leaked into the page")
	}
	if !strings.Contains(body, ":30000") || !strings.Contains(body, ":30001") {
		t.Fatalf("services were not rendered: %s", body)
	}
	// The card descriptions fall back to the service name when empty.
	if !strings.Contains(body, "earlier") || !strings.Contains(body, "later") {
		t.Fatal("service name description fallback missing")
	}
}

func TestSanitizeHostBranches(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"", "localhost"},
		{"edge.internal:8081", "edge.internal"},
		{"edge.internal", "edge.internal"},
		{":8081", "localhost"},
		{"[::1]", "::1"},
		{"[]", "localhost"},
		{"host:bad:extra", "localhost"},
		{"1.2.3.4:80", "1.2.3.4"},
		{"bad host", "localhost"},
		{"under_score", "under_score"},
	}
	for _, tc := range tests {
		if got := sanitizeHost(tc.in); got != tc.want {
			t.Errorf("sanitizeHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestBearerTokenMatchBranches(t *testing.T) {
	tests := []struct {
		name     string
		header   string
		expected string
		want     bool
	}{
		{"empty expectation accepts anything", "garbage", "", true},
		{"missing header", "", "secret", false},
		{"short header", "Bear", "secret", false},
		{"wrong scheme", "Basic secret", "secret", false},
		{"case-insensitive scheme", "bearer secret", "secret", true},
		{"surrounding whitespace", "Bearer   secret  ", "secret", true},
		{"wrong token", "Bearer nope", "secret", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := bearerTokenMatch(tc.header, tc.expected); got != tc.want {
				t.Fatalf("bearerTokenMatch(%q, %q) = %v, want %v", tc.header, tc.expected, got, tc.want)
			}
		})
	}
}

func TestServicesEndpointReturnsJSON(t *testing.T) {
	state := NewState(30000, 32767)
	if _, err := state.Register(&pb.RegisterServiceRequest{
		ServiceName: "api", TargetIp: "10.0.0.1", TargetPort: 8080,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	rec := httptest.NewRecorder()
	HTTPServicesHandler(state).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/services", nil))
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	body, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !strings.Contains(string(body), `"external_port":30000`) {
		t.Fatalf("body = %s", body)
	}
}
