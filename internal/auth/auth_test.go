package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/radryc/monofs/pkg/authz"

	"github.com/rydzu/ainfra/lb/pkg/registry"
)

func TestWrapRequiresAuthExceptPublicShell(t *testing.T) {
	a := &Authenticator{groups: map[string]bool{"sre": true}, serviceToken: "service-secret"}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := a.Wrap(next)

	for _, path := range []string{"/", "/ui", "/healthz", "/fonts/manrope.woff2"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNoContent {
			t.Fatalf("%s = %d, want 204", path, rec.Code)
		}
	}

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth API = %d, want 401", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	req.Header.Set("Authorization", "Bearer service-secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("service token API = %d, want 204", rec.Code)
	}
}

func TestControlGroups(t *testing.T) {
	a := &Authenticator{groups: map[string]bool{"sre": true}, serviceToken: "service-secret"}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := a.Wrap(next)

	user := authz.Identity{Subject: "alice", Email: "alice@example.com", Groups: []string{"developers"}}
	req := httptest.NewRequest(http.MethodPost, "/api/routes/443/drain", nil)
	req = req.WithContext(authz.ContextWithIdentity(req.Context(), user))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-sre control = %d, want 403", rec.Code)
	}

	sre := authz.Identity{Subject: "bob", Groups: []string{"SRE"}}
	req = httptest.NewRequest(http.MethodPost, "/api/routes/443/drain", nil)
	req = req.WithContext(authz.ContextWithIdentity(req.Context(), sre))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("sre control = %d, want 204", rec.Code)
	}

	service := authz.Identity{ClientID: "service:lb-edge"}
	req = httptest.NewRequest(http.MethodPost, "/api/routes/443/drain", nil)
	req = req.WithContext(authz.ContextWithIdentity(req.Context(), service))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("service control = %d, want 204", rec.Code)
	}
}

func TestServiceTokenSetsDashboardUser(t *testing.T) {
	a := &Authenticator{groups: map[string]bool{"sre": true}, serviceToken: "service-secret"}
	var got registry.UserInfo
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = registry.UserFrom(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	handler := a.Wrap(next)
	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	req.Header.Set("Authorization", "Bearer service-secret")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("service token /api/me = %d, want 204", rec.Code)
	}
	if !got.Authenticated || got.Auth != "service" || got.Principal != "service:lb-edge" {
		t.Fatalf("dashboard user = %+v", got)
	}
}
