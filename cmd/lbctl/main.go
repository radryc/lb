// lbctl is the operator CLI for the LB Edge registry.
//
// It talks to the same HTTP API as the dashboard:
//
//	lbctl routes list
//	lbctl routes show 443
//	lbctl routes drain 443
//	lbctl routes restore 443
//	lbctl backends drain 443 10.42.0.11:8443
//	lbctl backends restore 443 10.42.0.11:8443
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/radryc/monofs/pkg/authz"

	"github.com/rydzu/ainfra/lb/pkg/model"
)

const usageText = `lbctl — operate LB Edge routes and backends

Usage:
  lbctl [flags] status
  lbctl [flags] routes list
  lbctl [flags] routes show <port>
  lbctl [flags] routes drain <port>
  lbctl [flags] routes restore <port>
  lbctl [flags] backends drain <port> <ip:port>
  lbctl [flags] backends restore <port> <ip:port>
  lbctl [flags] drains list
  lbctl [flags] drains clear <id>
  lbctl [flags] login

Flags:
  --registry-url  Registry HTTP URL (default http://127.0.0.1:18081)
  --token         Bearer token (default LB_REGISTRY_TOKEN)
  --json          Print raw JSON
  --timeout       Request timeout (default 5s)
  --ca-file       Optional CA bundle for HTTPS
  --insecure      Skip TLS verification (development only)
  --token-file    Cached OIDC token file (default ~/.config/lb-edge/token)
  --reason        Reason recorded on a drain
  --ttl           Drain TTL such as 2h, or 0 for no expiry
`

type client struct {
	baseURL string
	token   string
	reason  string
	ttl     string
	http    *http.Client
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "lbctl:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("lbctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	registryURL := fs.String("registry-url", envOrDefault("LB_REGISTRY_URL", "http://127.0.0.1:18081"), "registry HTTP URL")
	token := fs.String("token", envOrDefault("LB_REGISTRY_TOKEN", ""), "bearer token")
	jsonOut := fs.Bool("json", false, "print raw JSON")
	timeout := fs.Duration("timeout", 5*time.Second, "request timeout")
	caFile := fs.String("ca-file", envOrDefault("LB_REGISTRY_CA_FILE", ""), "CA bundle for HTTPS")
	insecure := fs.Bool("insecure", boolFromEnv("LB_INSECURE_SKIP_VERIFY", false), "skip TLS verification (development only)")
	tokenFile := fs.String("token-file", envOrDefault("LB_TOKEN_FILE", defaultTokenFile()), "cached OIDC token file")
	issuer := fs.String("oidc-issuer", envOrDefault("LB_OIDC_ISSUER", ""), "OIDC issuer for login")
	clientID := fs.String("oidc-client-id", envOrDefault("LB_OIDC_CLIENT_ID", ""), "OIDC client id for login")
	clientSecret := fs.String("oidc-client-secret", envOrDefault("LB_OIDC_CLIENT_SECRET", ""), "OIDC client secret for login")
	scopes := fs.String("oidc-scopes", envOrDefault("LB_OIDC_SCOPES", "openid email profile offline_access"), "OIDC scopes for login")
	reason := fs.String("reason", envOrDefault("LB_DRAIN_REASON", ""), "reason recorded on a drain")
	ttl := fs.String("ttl", envOrDefault("LB_DRAIN_TTL", ""), "drain TTL such as 2h, or 0 for no expiry")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fmt.Fprint(stderr, usageText)
		return errors.New("missing command")
	}

	httpClient, err := newHTTPClient(*timeout, *caFile, *insecure)
	if err != nil {
		return err
	}
	c := &client{
		baseURL: strings.TrimRight(*registryURL, "/"), token: strings.TrimSpace(*token),
		reason: strings.TrimSpace(*reason), ttl: strings.TrimSpace(*ttl), http: httpClient,
	}
	if c.token == "" {
		if saved, err := os.ReadFile(*tokenFile); err == nil {
			c.token = strings.TrimSpace(string(saved))
		}
	}

	cmd := fs.Arg(0)
	rest := fs.Args()[1:]
	switch cmd {
	case "login":
		return login(*issuer, *clientID, *clientSecret, *scopes, *tokenFile, stdout)
	case "status", "overview":
		return c.status(stdout, *jsonOut)
	case "routes":
		return c.routes(stdout, rest, *jsonOut)
	case "backends":
		return c.backends(stdout, rest, *jsonOut)
	case "drains":
		return c.drains(stdout, rest, *jsonOut)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return nil
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func login(issuer, clientID, clientSecret, scopes, tokenFile string, out io.Writer) error {
	if strings.TrimSpace(issuer) == "" || strings.TrimSpace(clientID) == "" {
		return errors.New("login requires --oidc-issuer and --oidc-client-id (or LB_OIDC_ISSUER / LB_OIDC_CLIENT_ID)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	endpoints, err := authz.DiscoverEndpoints(ctx, issuer, nil)
	if err != nil {
		return err
	}
	flow := authz.NewDeviceFlowClient(clientID, strings.Fields(strings.ReplaceAll(scopes, ",", " ")), endpoints)
	flow.ClientSecret = clientSecret
	dev, err := flow.Authorize(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Open %s and enter code %s\n", dev.VerificationURI, dev.UserCode)
	if dev.VerificationURIComplete != "" {
		fmt.Fprintf(out, "Or open %s\n", dev.VerificationURIComplete)
	}
	token, err := flow.Poll(ctx, dev)
	if err != nil {
		return err
	}
	dir := filepath.Dir(tokenFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create token directory: %w", err)
	}
	saved := token.IDToken
	if saved == "" {
		saved = token.AccessToken
	}
	if err := os.WriteFile(tokenFile, []byte(saved+"\n"), 0o600); err != nil {
		return fmt.Errorf("write token file: %w", err)
	}
	fmt.Fprintf(out, "Saved SSO token to %s\n", tokenFile)
	return nil
}

func defaultTokenFile() string {
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config", "lb-edge", "token")
	}
	return ".lb-edge-token"
}

func (c *client) routes(out io.Writer, args []string, jsonOut bool) error {
	if len(args) == 0 {
		return errors.New("routes requires list, show, drain, or restore")
	}
	action := args[0]
	switch action {
	case "list":
		if len(args) != 1 {
			return errors.New("routes list takes no arguments")
		}
		return c.status(out, jsonOut)
	case "show", "drain", "restore":
		if len(args) != 2 {
			return fmt.Errorf("routes %s requires a port", action)
		}
		port, err := parsePort(args[1])
		if err != nil {
			return err
		}
		if action == "show" {
			var route model.RouteStatsResponse
			if err := c.get(fmt.Sprintf("/api/routes/%d", port), &route); err != nil {
				return err
			}
			if jsonOut {
				return printJSON(out, route)
			}
			printRoute(out, route)
			return nil
		}
		if err := c.control(fmt.Sprintf("/api/routes/%d/%s", port, action), action); err != nil {
			return err
		}
		fmt.Fprintf(out, "route :%d %s\n", port, action)
		return nil
	default:
		return fmt.Errorf("unknown routes action %q", action)
	}
}

func (c *client) backends(out io.Writer, args []string, jsonOut bool) error {
	if len(args) != 3 {
		return errors.New("backends requires drain|restore <port> <ip:port>")
	}
	action := args[0]
	if action != "drain" && action != "restore" {
		return fmt.Errorf("unknown backends action %q", action)
	}
	port, err := parsePort(args[1])
	if err != nil {
		return err
	}
	host, backendPort, err := splitHostPort(args[2])
	if err != nil {
		return err
	}
	if err := c.control(fmt.Sprintf("/api/routes/%d/backends/%s/%d/%s", port, url.PathEscape(host), backendPort, action), action); err != nil {
		return err
	}
	fmt.Fprintf(out, "backend %s:%d on route :%d %s\n", host, backendPort, port, action)
	return nil
}

func (c *client) drains(out io.Writer, args []string, jsonOut bool) error {
	if len(args) == 0 {
		return errors.New("drains requires list|clear")
	}
	switch args[0] {
	case "list":
		var response struct {
			Drains    []model.DrainRecord `json:"drains"`
			Persisted bool                `json:"persisted"`
		}
		if err := c.get("/api/drains", &response); err != nil {
			return err
		}
		if jsonOut {
			return printJSON(out, response)
		}
		if !response.Persisted {
			fmt.Fprintln(out, "durable drain store not configured; drains are process-local")
			return nil
		}
		if len(response.Drains) == 0 {
			fmt.Fprintln(out, "no active operator drains")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSCOPE\tROUTE\tBACKEND\tACTOR\tEXPIRES\tREASON")
		for _, record := range response.Drains {
			backend := ""
			if record.Scope == model.DrainScopeBackend {
				backend = fmt.Sprintf("%s:%d", record.BackendIP, record.BackendPort)
			}
			expires := "never"
			if record.ExpiresAt != nil {
				expires = record.ExpiresAt.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(tw, "%s\t%s\t:%d\t%s\t%s\t%s\t%s\n",
				record.ID, record.Scope, record.ExternalPort, backend, record.Actor, expires, record.Reason)
		}
		return tw.Flush()
	case "clear":
		if len(args) != 2 {
			return errors.New("drains clear requires a drain id (see lbctl drains list)")
		}
		if err := c.delete("/api/drains/" + url.PathEscape(args[1])); err != nil {
			return err
		}
		fmt.Fprintf(out, "drain %s cleared\n", args[1])
		return nil
	default:
		return fmt.Errorf("unknown drains action %q", args[0])
	}
}

func (c *client) status(out io.Writer, jsonOut bool) error {
	var overview model.OverviewResponse
	if err := c.get("/api/overview", &overview); err != nil {
		return err
	}
	if jsonOut {
		return printJSON(out, overview)
	}
	fmt.Fprintf(out, "routes: %d  connections: %d  healthy: %d/%d  p95 dial: %.1f ms\n\n",
		len(overview.Routes), overview.ActiveConnections, overview.HealthyBackends, overview.TotalBackends, overview.P95DialMs)
	tw := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
	if overview.VPNEnabled {
		fmt.Fprintln(tw, "LISTENER\tVPN DNS\tSERVICE\tACCOUNT\tPROTO\tHEALTH\tCONNS\tBACKENDS")
	} else {
		fmt.Fprintln(tw, "LISTENER\tSERVICE\tACCOUNT\tPROTO\tHEALTH\tCONNS\tBACKENDS")
	}
	for _, route := range overview.Routes {
		proto := strings.ToUpper(route.Protocol)
		if proto == "" {
			proto = "TCP"
		}
		if overview.VPNEnabled {
			fmt.Fprintf(tw, ":%d\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
				route.ExternalPort, strings.Join(route.VPNHostnames, ", "), route.ServiceName, route.Account, proto, route.Health, route.ActiveConnections,
				backendSummary(route.Backends))
			continue
		}
		fmt.Fprintf(tw, ":%d\t%s\t%s\t%s\t%s\t%d\t%s\n",
			route.ExternalPort, route.ServiceName, route.Account, proto, route.Health, route.ActiveConnections,
			backendSummary(route.Backends))
	}
	return tw.Flush()
}

func printRoute(out io.Writer, route model.RouteStatsResponse) {
	fmt.Fprintf(out, "route      :%d\n", route.ExternalPort)
	fmt.Fprintf(out, "service    %s\n", route.ServiceName)
	fmt.Fprintf(out, "account    %s\n", route.Account)
	proto := strings.ToUpper(route.Protocol)
	if proto == "" {
		proto = "TCP"
	}
	fmt.Fprintf(out, "protocol   %s\n", proto)
	fmt.Fprintf(out, "health     %s\n", route.Health)
	fmt.Fprintf(out, "conns      %d\n", route.ActiveConnections)
	if len(route.VPNHostnames) > 0 {
		fmt.Fprintf(out, "vpn dns    %s\n", strings.Join(route.VPNHostnames, ", "))
	}
	fmt.Fprintln(out, "backends:")
	for _, backend := range route.Backends {
		drained := ""
		if backend.OperatorDrained {
			drained = " operator-drained"
		}
		fmt.Fprintf(out, "  %s:%d  state=%s conns=%d failures=%d%s\n",
			backend.TargetIP, backend.TargetPort, backend.State, backend.ActiveConnections, backend.ConsecutiveFailures, drained)
	}
}

func backendSummary(backends []model.BackendStats) string {
	if len(backends) == 0 {
		return "—"
	}
	parts := make([]string, 0, len(backends))
	for _, backend := range backends {
		part := fmt.Sprintf("%s:%d(%s)", backend.TargetIP, backend.TargetPort, backend.State)
		if backend.OperatorDrained {
			part += "[drained]"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ", ")
}

func (c *client) get(path string, value any) error {
	return c.do(http.MethodGet, path, nil, value)
}

func (c *client) post(path string) error {
	return c.do(http.MethodPost, path, nil, nil)
}

func (c *client) delete(path string) error {
	return c.do(http.MethodDelete, path, nil, nil)
}

func (c *client) control(path, action string) error {
	if action != "drain" {
		return c.post(path)
	}
	payload, err := json.Marshal(map[string]string{"reason": c.reason, "ttl": c.ttl})
	if err != nil {
		return err
	}
	return c.do(http.MethodPost, path, payload, nil)
}

func (c *client) do(method, path string, body []byte, value any) error {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var body struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		if body.Error != "" {
			return fmt.Errorf("%s: %s", resp.Status, body.Error)
		}
		return fmt.Errorf("%s", resp.Status)
	}
	if value == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(value)
}

func newHTTPClient(timeout time.Duration, caFile string, insecure bool) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if insecure {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit development opt-in
	} else if strings.TrimSpace(caFile) != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file contains no certificates")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	return &http.Client{Timeout: timeout, Transport: transport}, nil
}

func parsePort(value string) (int32, error) {
	port, err := strconv.ParseInt(strings.TrimSpace(value), 10, 32)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("invalid port %q", value)
	}
	return int32(port), nil
}

func splitHostPort(value string) (string, int32, error) {
	host, portText, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, fmt.Errorf("invalid target %q (want ip:port): %w", value, err)
	}
	port, err := parsePort(portText)
	if err != nil {
		return "", 0, err
	}
	if strings.TrimSpace(host) == "" {
		return "", 0, fmt.Errorf("invalid target %q: empty host", value)
	}
	return host, port, nil
}

func printJSON(out io.Writer, value any) error {
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func envOrDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func boolFromEnv(key string, fallback bool) bool {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback
	}
	return parsed
}
