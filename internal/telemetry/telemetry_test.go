package telemetry

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rydzu/ainfra/lb/internal/buildinfo"
	"go.opentelemetry.io/otel/attribute"
	apilog "go.opentelemetry.io/otel/log"
)

func TestServiceName(t *testing.T) {
	t.Run("first non-empty wins", func(t *testing.T) {
		t.Setenv("TEST_SVC_A", "  ")
		t.Setenv("TEST_SVC_B", " from-b ")
		t.Setenv("TEST_SVC_C", "from-c")
		if got := ServiceName("fallback", "TEST_SVC_A", "TEST_SVC_B", "TEST_SVC_C"); got != "from-b" {
			t.Fatalf("ServiceName = %q, want %q", got, "from-b")
		}
	})

	t.Run("falls back when unset", func(t *testing.T) {
		if got := ServiceName("fallback", "TEST_SVC_UNSET_XYZ"); got != "fallback" {
			t.Fatalf("ServiceName = %q, want fallback", got)
		}
	})
}

func TestNormalizeEndpoint(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "whitespace", in: "   ", want: ""},
		{name: "plain hostport", in: "collector:4317", want: "collector:4317"},
		{name: "http scheme stripped", in: "http://collector:4317", want: "collector:4317"},
		{name: "https scheme stripped", in: "https://collector.example.com:443", want: "collector.example.com:443"},
		{name: "trims surrounding space", in: "  http://collector:4317  ", want: "collector:4317"},
		{name: "non-http scheme kept", in: "grpc://collector:4317", want: "grpc://collector:4317"},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := normalizeEndpoint(tt.in); got != tt.want {
				t.Fatalf("normalizeEndpoint(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestSeverityText(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   apilog.Severity
		want string
	}{
		{apilog.SeverityFatal, "FATAL"},
		{apilog.SeverityError, "ERROR"},
		{apilog.SeverityWarn, "WARN"},
		{apilog.SeverityInfo, "INFO"},
		{apilog.SeverityDebug, "INFO"},
	}

	for _, tt := range tests {
		if got := severityText(tt.in); got != tt.want {
			t.Fatalf("severityText(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestBuildResourceAttributes(t *testing.T) {
	originalCommit := buildinfo.Commit
	t.Cleanup(func() { buildinfo.Commit = originalCommit })

	buildinfo.Commit = "unknown"
	attrs := buildResourceAttributes(Config{
		ServiceName: "lb-test",
		Component:   "edge",
		InstanceID:  "instance-1",
	})
	if len(attrs) != 4 {
		t.Fatalf("expected 4 attributes without a commit, got %d: %v", len(attrs), attrs)
	}
	assertAttr(t, attrs, "service.name", "lb-test")
	assertAttr(t, attrs, "service.instance.id", "instance-1")
	assertAttr(t, attrs, "guardian.component", "edge")
	assertAttr(t, attrs, "service.version", buildinfo.Version)

	buildinfo.Commit = "abc123"
	attrs = buildResourceAttributes(Config{ServiceName: "lb-test"})
	if len(attrs) != 5 {
		t.Fatalf("expected 5 attributes with a commit, got %d: %v", len(attrs), attrs)
	}
	assertAttr(t, attrs, "vcs.revision", "abc123")
}

func assertAttr(t *testing.T, attrs []attribute.KeyValue, key, want string) {
	t.Helper()
	for _, attr := range attrs {
		if string(attr.Key) == key {
			if attr.Value.AsString() != want {
				t.Fatalf("attribute %q = %q, want %q", key, attr.Value.AsString(), want)
			}
			return
		}
	}
	t.Fatalf("attribute %q not found in %v", key, attrs)
}

func TestSetupWithoutEndpointIsDisabled(t *testing.T) {
	handle, err := Setup(context.Background(), Config{})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if handle.Enabled() {
		t.Fatal("handle without endpoint should be disabled")
	}
	if err := handle.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown of disabled handle: %v", err)
	}

	var nilHandle *Handle
	if nilHandle.Enabled() {
		t.Fatal("nil handle should not be enabled")
	}
	if err := nilHandle.Shutdown(context.Background()); err != nil {
		t.Fatalf("nil Shutdown: %v", err)
	}
}

func TestSetupWithEndpointEnablesProviders(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	handle, err := Setup(ctx, Config{
		Endpoint:       "http://127.0.0.1:1",
		ServiceName:    "lb-test",
		Component:      "test",
		InstanceID:     "test-1",
		Insecure:       true,
		MetricInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if !handle.Enabled() {
		t.Fatal("handle with endpoint should be enabled")
	}

	EmitInfo(ctx, "lb/test", "enabled")
	EmitWarn(ctx, "lb/test", "warn")
	EmitError(ctx, "lb/test", "error")

	// The exporters retry against the unreachable endpoint, so bound the
	// shutdown and accept the resulting deadline error.
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer shutdownCancel()
	_ = handle.Shutdown(shutdownCtx)
}

func TestEmitWithoutProviderIsSafe(t *testing.T) {
	t.Parallel()

	EmitInfo(context.Background(), "scope", "info")
	EmitWarn(context.Background(), "scope", "warn")
	EmitError(context.Background(), "scope", "error")
}

func TestStdLogWriterBuffersPartialLines(t *testing.T) {
	t.Parallel()

	var got []string
	writer := &stdLogWriter{
		scope: "test",
		emit: func(_ context.Context, scope string, severity apilog.Severity, message string) {
			if scope != "test" {
				t.Fatalf("unexpected scope %q", scope)
			}
			if severity == apilog.SeverityFatal {
				t.Fatalf("unexpected fatal severity for %q", message)
			}
			got = append(got, message)
		},
	}

	if n, err := writer.Write([]byte("partial ")); err != nil || n != len("partial ") {
		t.Fatalf("Write partial = (%d, %v)", n, err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no emission before newline, got %v", got)
	}

	if _, err := writer.Write([]byte("line\nsecond\n\nthird")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	want := []string{"partial line", "second"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("emitted %v, want %v", got, want)
	}

	// The trailing partial line is emitted once its newline arrives.
	if _, err := writer.Write([]byte("\n")); err != nil {
		t.Fatalf("Write final newline: %v", err)
	}
	want = append(want, "third")
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("emitted %v, want %v", got, want)
	}
}

func TestStdLogWriterElidesEmptyLines(t *testing.T) {
	t.Parallel()

	var emitted int
	writer := &stdLogWriter{
		scope: "test",
		emit: func(context.Context, string, apilog.Severity, string) {
			emitted++
		},
	}
	if _, err := writer.Write([]byte("\n \n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if emitted != 0 {
		t.Fatalf("expected empty lines to be skipped, emitted %d", emitted)
	}
}

func TestNewStdLogWriterWritesWithoutProvider(t *testing.T) {
	t.Parallel()

	writer := NewStdLogWriter("lb/test")
	if _, err := writer.Write([]byte("hello\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
}

func TestSeverityForLine(t *testing.T) {
	t.Parallel()

	tests := []struct {
		line string
		want apilog.Severity
	}{
		{line: "panic: boom", want: apilog.SeverityFatal},
		{line: "FATAL something", want: apilog.SeverityFatal},
		{line: "an error occurred", want: apilog.SeverityError},
		{line: "request failed", want: apilog.SeverityError},
		{line: "warning: slow", want: apilog.SeverityWarn},
		{line: "all good", want: apilog.SeverityInfo},
	}

	for _, tt := range tests {
		if got := severityForLine(tt.line); got != tt.want {
			t.Fatalf("severityForLine(%q) = %v, want %v", tt.line, got, tt.want)
		}
	}
}
