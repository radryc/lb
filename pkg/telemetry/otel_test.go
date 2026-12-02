package telemetry

import (
	"context"
	"testing"
)

func TestInitMetrics(t *testing.T) {
	runtime, err := InitMetrics(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("InitMetrics: %v", err)
	}
	if runtime == nil {
		t.Fatal("InitMetrics returned nil runtime")
	}
	if runtime.Provider == nil {
		t.Fatal("InitMetrics returned a runtime without a provider")
	}
	if runtime.Meter == nil {
		t.Fatal("InitMetrics returned a runtime without a meter")
	}
	if err := runtime.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestNilRuntimeShutdownIsSafe(t *testing.T) {
	var runtime *Runtime
	if err := runtime.Shutdown(context.Background()); err != nil {
		t.Fatalf("nil Shutdown: %v", err)
	}
}

func TestRuntimeWithNilProviderShutdownIsSafe(t *testing.T) {
	runtime := &Runtime{}
	if err := runtime.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown without provider: %v", err)
	}
}
