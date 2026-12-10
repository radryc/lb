package tlsutil

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/radryc/tlsx/pki"
)

func generateBundle(t *testing.T) *pki.Bundle {
	t.Helper()
	bundle, err := pki.Generate(pki.Options{
		Dir:         t.TempDir(),
		TrustDomain: "strata.test",
		Validity:    time.Hour,
		Services: []pki.Service{
			{Name: "svc", Namespace: "lb", IPs: []string{"127.0.0.1"}},
		},
	})
	if err != nil {
		t.Fatalf("pki.Generate: %v", err)
	}
	return bundle
}

func clearStrataEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"STRATA_TLS_MODE",
		"STRATA_TLS_CERT_FILE",
		"STRATA_TLS_KEY_FILE",
		"STRATA_TLS_CA_FILE",
		"STRATA_TLS_SERVER_NAME",
		"STRATA_TLS_REQUIRE_CLIENT_CERT",
		"STRATA_TLS_ALLOWED_SPIFFE_IDS",
		"STRATA_TLS_EXPECTED_SPIFFE_IDS",
		"STRATA_TLS_PQC",
	} {
		t.Setenv(key, "")
	}
}

func TestResolvePlaintextDefault(t *testing.T) {
	clearStrataEnv(t)

	settings, err := Resolve(Legacy{})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if settings.ServerEnabled() || settings.ClientEnabled() {
		t.Fatal("no configuration must leave TLS disabled")
	}
}

func TestResolveLegacyCertificate(t *testing.T) {
	clearStrataEnv(t)
	bundle := generateBundle(t)
	identity := bundle.Services["svc"]

	settings, err := Resolve(Legacy{CertFile: identity.CertFile, KeyFile: identity.KeyFile})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if !settings.ServerEnabled() || !settings.ClientEnabled() {
		t.Fatal("legacy certificate must enable TLS")
	}
	if settings.Mode != "off" {
		t.Fatalf("mode = %q, want off for the legacy path", settings.Mode)
	}
}

func TestResolvePrefersStrataEnvOverLegacy(t *testing.T) {
	bundle := generateBundle(t)
	identity := bundle.Services["svc"]
	t.Setenv("STRATA_TLS_MODE", "required")
	t.Setenv("STRATA_TLS_CERT_FILE", identity.CertFile)
	t.Setenv("STRATA_TLS_KEY_FILE", identity.KeyFile)
	t.Setenv("STRATA_TLS_CA_FILE", bundle.CAFile)
	t.Setenv("STRATA_TLS_SERVER_NAME", "localhost")
	t.Setenv("STRATA_TLS_REQUIRE_CLIENT_CERT", "false")

	settings, err := Resolve(Legacy{
		CertFile:           "/does/not/exist.crt",
		KeyFile:            "/does/not/exist.key",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if settings.Source != "STRATA_TLS_*" {
		t.Fatalf("source = %q, want STRATA_TLS_*", settings.Source)
	}
	if settings.Client == nil || settings.Client.InsecureSkipVerify {
		t.Fatal("STRATA_TLS_* must win and must never disable verification")
	}
	if len(settings.Warnings) == 0 {
		t.Fatal("expected warnings about ignored legacy flags")
	}
}

func TestResolveRejectsInvalidMode(t *testing.T) {
	clearStrataEnv(t)
	t.Setenv("STRATA_TLS_MODE", "sometimes")

	if _, err := Resolve(Legacy{}); err == nil {
		t.Fatal("expected an error for an invalid STRATA_TLS_MODE")
	}
}

func clearKVSTLSEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		"LB_KVS_TLS_MODE",
		"LB_KVS_TLS_CA_FILE",
		"LB_KVS_TLS_CERT_FILE",
		"LB_KVS_TLS_KEY_FILE",
		"LB_KVS_TLS_SERVER_NAME",
	} {
		t.Setenv(key, "")
	}
}

func TestKVSClientConfigPlaintextWhenNoCA(t *testing.T) {
	clearStrataEnv(t)
	clearKVSTLSEnv(t)
	missing := t.TempDir()
	t.Setenv("LB_KVS_TLS_CA_FILE", missing+"/ca.crt")
	t.Setenv("LB_KVS_TLS_CERT_FILE", missing+"/tls.crt")
	t.Setenv("LB_KVS_TLS_KEY_FILE", missing+"/tls.key")

	cfg, err := KVSClientConfig()
	if err != nil {
		t.Fatalf("KVSClientConfig: %v", err)
	}
	if cfg != nil {
		t.Fatal("missing CA file must leave the KVS client in plaintext")
	}
}

func TestKVSClientConfigUsesMountedCertificate(t *testing.T) {
	clearStrataEnv(t)
	clearKVSTLSEnv(t)
	bundle := generateBundle(t)
	identity := bundle.Services["svc"]
	t.Setenv("LB_KVS_TLS_CA_FILE", bundle.CAFile)
	t.Setenv("LB_KVS_TLS_CERT_FILE", identity.CertFile)
	t.Setenv("LB_KVS_TLS_KEY_FILE", identity.KeyFile)
	t.Setenv("LB_KVS_TLS_SERVER_NAME", "node-a.monofs.svc.cluster.local")

	cfg, err := KVSClientConfig()
	if err != nil {
		t.Fatalf("KVSClientConfig: %v", err)
	}
	if cfg == nil {
		t.Fatal("a mounted CA bundle must enable TLS")
	}
	if cfg.RootCAs == nil {
		t.Fatal("expected the mounted CA bundle to be used")
	}
	if cfg.ServerName != "node-a.monofs.svc.cluster.local" {
		t.Fatalf("server name = %q", cfg.ServerName)
	}
	if cfg.GetClientCertificate == nil {
		t.Fatal("expected the mounted client certificate to be used")
	}
}

func TestKVSClientConfigRequiredNeedsCA(t *testing.T) {
	clearStrataEnv(t)
	clearKVSTLSEnv(t)
	missing := t.TempDir()
	t.Setenv("LB_KVS_TLS_MODE", "required")
	t.Setenv("LB_KVS_TLS_CA_FILE", missing+"/ca.crt")

	if _, err := KVSClientConfig(); err == nil {
		t.Fatal("required mode must fail when the CA bundle is missing")
	}
}

func TestKVSClientConfigOffDisablesTLS(t *testing.T) {
	clearStrataEnv(t)
	clearKVSTLSEnv(t)
	bundle := generateBundle(t)
	t.Setenv("LB_KVS_TLS_MODE", "off")
	t.Setenv("LB_KVS_TLS_CA_FILE", bundle.CAFile)

	cfg, err := KVSClientConfig()
	if err != nil {
		t.Fatalf("KVSClientConfig: %v", err)
	}
	if cfg != nil {
		t.Fatal("mode=off must force plaintext")
	}
}

func TestKVSClientConfigRejectsInvalidMode(t *testing.T) {
	clearStrataEnv(t)
	clearKVSTLSEnv(t)
	t.Setenv("LB_KVS_TLS_MODE", "sometimes")

	if _, err := KVSClientConfig(); err == nil {
		t.Fatal("expected an error for an invalid LB_KVS_TLS_MODE")
	}
}

func TestResolveAppliesRequiredPQ(t *testing.T) {
	clearStrataEnv(t)
	bundle := generateBundle(t)
	identity := bundle.Services["svc"]
	t.Setenv("STRATA_TLS_MODE", "required")
	t.Setenv("STRATA_TLS_CERT_FILE", identity.CertFile)
	t.Setenv("STRATA_TLS_KEY_FILE", identity.KeyFile)
	t.Setenv("STRATA_TLS_CA_FILE", bundle.CAFile)
	t.Setenv("STRATA_TLS_REQUIRE_CLIENT_CERT", "false")
	t.Setenv("STRATA_TLS_PQC", "required")

	settings, err := Resolve(Legacy{})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if settings.Server == nil || settings.Client == nil {
		t.Fatal("expected TLS server and client")
	}
	for name, cfg := range map[string]*tls.Config{"server": settings.Server, "client": settings.Client} {
		if cfg.MinVersion != tls.VersionTLS13 {
			t.Fatalf("%s MinVersion = %x, want TLS 1.3", name, cfg.MinVersion)
		}
		if len(cfg.CurvePreferences) == 0 || cfg.CurvePreferences[0] != tls.X25519MLKEM768 {
			t.Fatalf("%s CurvePreferences = %v", name, cfg.CurvePreferences)
		}
	}
}
