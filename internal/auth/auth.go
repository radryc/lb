// Package auth wires OIDC SSO and service-token authentication into the
// LB Edge registry UI and API.
package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/radryc/monofs/pkg/authz"

	"github.com/rydzu/ainfra/lb/pkg/registry"
)

// Config is loaded from LB_* / OIDC_* environment variables.
type Config struct {
	Issuer        string
	Audience      string
	JWKSURL       string
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	AuthURL       string
	TokenURL      string
	EndSessionURL string
	Scopes        []string
	SessionDir    string
	ControlGroups []string
	ServiceToken  string
	Require       bool
}

// ConfigFromEnv reads the LB SSO configuration.
func ConfigFromEnv() Config {
	scopes := strings.Fields(strings.ReplaceAll(env("LB_OIDC_SCOPES", "openid email profile offline_access"), ",", " "))
	issuer := env("LB_OIDC_ISSUER", env("OIDC_ISSUER", ""))
	require := boolEnv("LB_AUTH_REQUIRE", false)
	if strings.TrimSpace(issuer) != "" && strings.TrimSpace(os.Getenv("LB_AUTH_REQUIRE")) == "" {
		require = true
	}
	return Config{
		Issuer:        issuer,
		Audience:      env("LB_OIDC_AUDIENCE", ""),
		JWKSURL:       env("LB_OIDC_JWKS_URL", ""),
		ClientID:      env("LB_OIDC_CLIENT_ID", ""),
		ClientSecret:  env("LB_OIDC_CLIENT_SECRET", ""),
		RedirectURL:   env("LB_OIDC_REDIRECT_URL", ""),
		AuthURL:       env("LB_OIDC_AUTH_URL", ""),
		TokenURL:      env("LB_OIDC_TOKEN_URL", ""),
		EndSessionURL: env("LB_OIDC_END_SESSION_URL", ""),
		Scopes:        scopes,
		SessionDir:    env("LB_OIDC_SESSION_DIR", ""),
		ControlGroups: splitCSV(env("LB_CONTROL_GROUPS", "platform-admins,sre")),
		ServiceToken:  env("LB_REGISTRY_TOKEN", ""),
		Require:       require,
	}
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func boolEnv(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	switch strings.ToLower(raw) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func splitCSV(raw string) []string {
	out := make([]string, 0)
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// Authenticator wraps the registry handler with OIDC login and authorization.
type Authenticator struct {
	web          *authz.WebAuthenticator
	groups       map[string]bool
	serviceToken string
}

// New builds the authenticator. It returns nil when no OIDC provider and no
// service token are configured, leaving the legacy token middleware in charge.
func New(ctx context.Context, cfg Config) (*Authenticator, error) {
	issuer := strings.TrimSpace(cfg.Issuer)
	if issuer == "" {
		if strings.TrimSpace(cfg.ServiceToken) == "" && cfg.Require {
			return nil, errors.New("auth: LB_OIDC_ISSUER or LB_REGISTRY_TOKEN is required when LB_AUTH_REQUIRE=true")
		}
		return nil, nil
	}
	audience := strings.TrimSpace(cfg.Audience)
	if audience == "" {
		audience = cfg.ClientID
	}
	verifier, err := authz.NewOIDCVerifier(authz.OIDCConfig{Issuer: issuer, Audience: audience, JWKSURL: cfg.JWKSURL})
	if err != nil {
		return nil, fmt.Errorf("auth: OIDC verifier: %w", err)
	}
	groups := make(map[string]bool, len(cfg.ControlGroups))
	for _, group := range cfg.ControlGroups {
		groups[strings.ToLower(group)] = true
	}
	a := &Authenticator{groups: groups, serviceToken: strings.TrimSpace(cfg.ServiceToken)}
	if cfg.ClientID != "" && cfg.ClientSecret != "" && cfg.RedirectURL != "" {
		endpoints := authz.OAuthEndpoints{
			AuthURL:       strings.TrimSpace(cfg.AuthURL),
			TokenURL:      strings.TrimSpace(cfg.TokenURL),
			EndSessionURL: strings.TrimSpace(cfg.EndSessionURL),
		}
		web, err := authz.NewWebAuthenticator(ctx, authz.WebAuthConfig{
			Issuer:            issuer,
			ClientID:          cfg.ClientID,
			ClientSecret:      cfg.ClientSecret,
			RedirectURL:       cfg.RedirectURL,
			EndSessionURL:     cfg.EndSessionURL,
			Endpoints:         endpoints,
			Scopes:            cfg.Scopes,
			Verifier:          verifier,
			RoutePrefix:       "/auth",
			CookieName:        "lb_session",
			PostLoginRedirect: "/",
			RequireLogin:      false,
			ExemptPaths:       []string{"/", "/ui", "/fonts", "/healthz", "/ready", "/metrics", "/favicon.ico"},
		})
		if err != nil {
			return nil, fmt.Errorf("auth: web authenticator: %w", err)
		}
		a.web = web
	}
	return a, nil
}

func (a *Authenticator) Wrap(next http.Handler) http.Handler {
	guarded := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.web == nil && strings.HasPrefix(r.URL.Path, "/auth/") {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if a.publicPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		identity, _ := authz.IdentityFromContext(r.Context())
		authKind := "oidc"
		if identity.IsAnonymous() && a.serviceToken != "" && bearerMatches(r.Header.Get("Authorization"), a.serviceToken) {
			identity = authz.Identity{ClientID: "service:lb-edge"}
			authKind = "service"
			r = r.WithContext(authz.ContextWithIdentity(r.Context(), identity))
		} else if identity.IsAnonymous() {
			if wantsHTML(r) {
				http.Redirect(w, r, "/auth/login", http.StatusSeeOther)
				return
			}
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		if a.controlPath(r.URL.Path) && !a.allowed(identity) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "control access denied"})
			return
		}
		r = r.WithContext(registry.WithActor(r.Context(), identity.PrincipalID()))
		r = r.WithContext(registry.WithUser(r.Context(), registry.UserInfo{
			Authenticated: true,
			Principal:     identity.PrincipalID(),
			Email:         identity.Email,
			Groups:        append([]string(nil), identity.Groups...),
			Auth:          authKind,
		}))
		next.ServeHTTP(w, r)
	})
	if a.web != nil {
		return a.web.Handler(guarded)
	}
	return guarded
}

func (a *Authenticator) publicPath(path string) bool {
	return path == "/" || path == "/ui" || path == "/healthz" || path == "/ready" || path == "/metrics" ||
		strings.HasPrefix(path, "/fonts/") || strings.HasPrefix(path, "/assets/") || path == "/favicon.ico"
}

func (a *Authenticator) controlPath(path string) bool {
	if !strings.HasPrefix(path, "/api/") {
		return false
	}
	if path == "/api/drains" || strings.HasPrefix(path, "/api/drains/") {
		return true
	}
	return strings.HasPrefix(path, "/api/routes/") && (strings.HasSuffix(path, "/drain") || strings.HasSuffix(path, "/restore"))
}

func (a *Authenticator) allowed(identity authz.Identity) bool {
	if identity.ClientID != "" {
		return true
	}
	if len(a.groups) == 0 {
		return true
	}
	for _, group := range identity.Groups {
		if a.groups[strings.ToLower(strings.TrimSpace(group))] {
			return true
		}
	}
	return false
}

func bearerMatches(header, expected string) bool {
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(header[len(prefix):])), []byte(expected)) == 1
}

func wantsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html") || r.Header.Get("Sec-Fetch-Mode") == "navigate"
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
