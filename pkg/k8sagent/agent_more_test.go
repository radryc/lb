package k8sagent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/rydzu/ainfra/lb/pkg/pb"
	"google.golang.org/grpc"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"
)

// fakeRegistry is a thread-safe DiscoveryRegistryClient that can inject RPC
// errors.
type fakeRegistry struct {
	mu            sync.Mutex
	registered    []*pb.RegisterServiceRequest
	deregistered  []*pb.DeregisterServiceRequest
	registerErr   error
	deregisterErr error
}

func (r *fakeRegistry) RegisterService(_ context.Context, in *pb.RegisterServiceRequest, _ ...grpc.CallOption) (*pb.RegisterServiceResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.registered = append(r.registered, in)
	if r.registerErr != nil {
		return nil, r.registerErr
	}
	return &pb.RegisterServiceResponse{}, nil
}

func (r *fakeRegistry) DeregisterService(_ context.Context, in *pb.DeregisterServiceRequest, _ ...grpc.CallOption) (*pb.DeregisterServiceResponse, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deregistered = append(r.deregistered, in)
	if r.deregisterErr != nil {
		return nil, r.deregisterErr
	}
	return &pb.DeregisterServiceResponse{Removed: true}, nil
}

func (r *fakeRegistry) ListServices(_ context.Context, _ *pb.ListServicesRequest, _ ...grpc.CallOption) (*pb.ListServicesResponse, error) {
	return &pb.ListServicesResponse{}, nil
}

func (r *fakeRegistry) counts() (registered, deregistered int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.registered), len(r.deregistered)
}

func writeKubeconfig(t *testing.T, server string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	content := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- cluster:
    server: %s
  name: fake
contexts:
- context:
    cluster: fake
    user: fake
  name: fake
current-context: fake
users:
- name: fake
  user:
    token: fake-token
`, server)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write kubeconfig: %v", err)
	}
	return path
}

func isolateKubeEnv(t *testing.T) {
	t.Helper()
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
}

func TestNewFromKubeconfig(t *testing.T) {
	isolateKubeEnv(t)
	t.Setenv("KUBECONFIG", writeKubeconfig(t, "http://127.0.0.1:1"))

	agent, err := New(context.Background(), "127.0.0.1:1")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if agent == nil || agent.client == nil || agent.rpc == nil {
		t.Fatalf("agent = %+v", agent)
	}
	if agent.known == nil {
		t.Fatal("known map was not initialized")
	}
}

func TestNewRejectsInvalidKubeconfig(t *testing.T) {
	isolateKubeEnv(t)
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "missing"))

	if _, err := New(context.Background(), "127.0.0.1:1"); err == nil {
		t.Fatal("New accepted a missing kubeconfig")
	}
}

func TestNewRejectsMalformedKubeconfig(t *testing.T) {
	isolateKubeEnv(t)
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("not: [valid, kubeconfig"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	t.Setenv("KUBECONFIG", path)

	if _, err := New(context.Background(), "127.0.0.1:1"); err == nil {
		t.Fatal("New accepted a malformed kubeconfig")
	}
}

func TestRunReconcilesExistingEndpoints(t *testing.T) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "otel",
			Name:        "collector",
			Annotations: map[string]string{annotationExpose: "true"},
		},
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "otlp-grpc", Port: 4317}}},
	}
	eps := &corev1.Endpoints{
		ObjectMeta: metav1.ObjectMeta{Namespace: "otel", Name: "collector"},
		Subsets: []corev1.EndpointSubset{{
			Addresses: []corev1.EndpointAddress{{IP: "10.244.3.33"}},
			Ports:     []corev1.EndpointPort{{Name: "otlp-grpc", Port: 4317}},
		}},
	}
	rpc := &fakeRegistry{}
	agent := &Agent{
		client: fake.NewSimpleClientset(svc, eps),
		rpc:    rpc,
		known:  map[string]map[string]Endpoint{},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx, "otel") }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if registered, _ := rpc.counts(); registered > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Give the informer a moment to report HasSynced before cancelling; the
	// AddFunc above can fire just before WaitForCacheSync observes the sync.
	time.Sleep(200 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}

	registered, _ := rpc.counts()
	if registered == 0 {
		t.Fatal("Run did not reconcile the existing Endpoints object")
	}
}

func TestRunFailsWhenCacheCannotSync(t *testing.T) {
	agent := &Agent{
		client: fake.NewSimpleClientset(),
		rpc:    &fakeRegistry{},
		known:  map[string]map[string]Endpoint{},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancellation before the informer can sync

	if err := agent.Run(ctx, "otel"); err == nil {
		t.Fatal("Run succeeded with an already-cancelled context")
	}
}

func exposedEndpoints(namespace, name, ip string, port int32) *corev1.Endpoints {
	return &corev1.Endpoints{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
			Annotations: map[string]string{
				annotationExpose: "true",
			},
		},
		Subsets: []corev1.EndpointSubset{{
			Addresses: []corev1.EndpointAddress{{IP: ip}},
			Ports:     []corev1.EndpointPort{{Port: port}},
		}},
	}
}

func TestReconcileAddUpdateRemove(t *testing.T) {
	rpc := &fakeRegistry{}
	agent := &Agent{client: fake.NewSimpleClientset(), rpc: rpc, known: map[string]map[string]Endpoint{}}
	ctx := context.Background()

	// Initial registration.
	agent.reconcile(ctx, exposedEndpoints("ns", "svc", "10.0.0.1", 80))
	registered, _ := rpc.counts()
	if registered != 1 {
		t.Fatalf("registered = %d, want 1", registered)
	}
	if got := agent.snapshotKnown("ns/svc"); len(got) != 1 {
		t.Fatalf("known = %#v", got)
	}

	// A resync re-registers idempotently so a restarted registry is repopulated.
	agent.reconcile(ctx, exposedEndpoints("ns", "svc", "10.0.0.1", 80))
	if registered, _ := rpc.counts(); registered != 2 {
		t.Fatalf("resync registrations = %d, want 2", registered)
	}

	// A new endpoint is registered, the old one deregistered.
	updated := exposedEndpoints("ns", "svc", "10.0.0.2", 80)
	agent.reconcile(ctx, updated)
	registered, deregistered := rpc.counts()
	if registered != 3 || deregistered != 1 {
		t.Fatalf("registered=%d deregistered=%d", registered, deregistered)
	}
	got := agent.snapshotKnown("ns/svc")
	if _, ok := got["10.0.0.2:80"]; !ok || len(got) != 1 {
		t.Fatalf("known after update = %#v", got)
	}

	// Non-Endpoints objects are ignored.
	agent.reconcile(ctx, struct{}{})
}

func TestReconcileRetriesFailedCalls(t *testing.T) {
	rpc := &fakeRegistry{registerErr: errors.New("register down")}
	agent := &Agent{client: fake.NewSimpleClientset(), rpc: rpc, known: map[string]map[string]Endpoint{}}
	ctx := context.Background()

	agent.reconcile(ctx, exposedEndpoints("ns", "svc", "10.0.0.1", 80))
	if got := agent.snapshotKnown("ns/svc"); len(got) != 0 {
		t.Fatalf("failed registration was tracked: %#v", got)
	}

	// Now let registration succeed and seed a known entry, then make the
	// deregistration fail: the entry must stay tracked so it is retried.
	rpc.registerErr = nil
	agent.reconcile(ctx, exposedEndpoints("ns", "svc", "10.0.0.1", 80))
	if got := agent.snapshotKnown("ns/svc"); len(got) != 1 {
		t.Fatalf("known = %#v", got)
	}

	rpc.deregisterErr = errors.New("deregister down")
	agent.reconcile(ctx, exposedEndpoints("ns", "svc", "10.0.0.2", 80))
	got := agent.snapshotKnown("ns/svc")
	if _, ok := got["10.0.0.1:80"]; !ok {
		t.Fatalf("failed deregistration was dropped: %#v", got)
	}
	if _, ok := got["10.0.0.2:80"]; !ok {
		t.Fatalf("new registration missing: %#v", got)
	}
}

func TestReconcileUnexposedDeregisters(t *testing.T) {
	unexposed := exposedEndpoints("ns", "svc", "10.0.0.1", 80)
	delete(unexposed.Annotations, annotationExpose)

	rpc := &fakeRegistry{}
	agent := &Agent{client: fake.NewSimpleClientset(), rpc: rpc, known: map[string]map[string]Endpoint{}}
	agent.setKnown("ns/svc", map[string]Endpoint{"10.0.0.1:80": {IP: "10.0.0.1", Port: 80}})

	agent.reconcile(context.Background(), unexposed)
	_, deregistered := rpc.counts()
	if deregistered != 1 {
		t.Fatalf("deregistered = %d, want 1", deregistered)
	}
	if got := agent.snapshotKnown("ns/svc"); len(got) != 0 {
		t.Fatalf("known after unexpose = %#v", got)
	}

	// A failing deregistration retains the endpoint for the next resync.
	rpc.deregisterErr = errors.New("down")
	agent.setKnown("ns/svc", map[string]Endpoint{"10.0.0.1:80": {IP: "10.0.0.1", Port: 80}})
	agent.reconcile(context.Background(), unexposed)
	if got := agent.snapshotKnown("ns/svc"); len(got) != 1 {
		t.Fatalf("failed unexpose deregistration was dropped: %#v", got)
	}
}

func TestHandleDelete(t *testing.T) {
	rpc := &fakeRegistry{}
	agent := &Agent{client: fake.NewSimpleClientset(), rpc: rpc, known: map[string]map[string]Endpoint{}}
	ep := exposedEndpoints("ns", "svc", "10.0.0.1", 80)
	agent.setKnown("ns/svc", map[string]Endpoint{"10.0.0.1:80": {IP: "10.0.0.1", Port: 80}})

	agent.handleDelete(context.Background(), ep)
	if _, deregistered := rpc.counts(); deregistered != 1 {
		t.Fatalf("deregistered = %d, want 1", deregistered)
	}
	if got := agent.snapshotKnown("ns/svc"); len(got) != 0 {
		t.Fatalf("known = %#v", got)
	}

	// A DeleteFunc may deliver a tombstone.
	agent.setKnown("ns/svc", map[string]Endpoint{"10.0.0.1:80": {IP: "10.0.0.1", Port: 80}})
	agent.handleDelete(context.Background(), cache.DeletedFinalStateUnknown{Key: "ns/svc", Obj: ep})
	if _, deregistered := rpc.counts(); deregistered != 2 {
		t.Fatalf("tombstone deregistered = %d, want 2", deregistered)
	}

	// Unexpected object types are ignored.
	agent.handleDelete(context.Background(), struct{}{})
	agent.handleDelete(context.Background(), cache.DeletedFinalStateUnknown{Key: "ns/svc", Obj: struct{}{}})

	// A failing deregistration is logged but the local state is still cleared,
	// because the object itself is gone.
	rpc.deregisterErr = errors.New("deregister down")
	agent.setKnown("ns/svc", map[string]Endpoint{"10.0.0.1:80": {IP: "10.0.0.1", Port: 80}})
	agent.handleDelete(context.Background(), ep)
	if got := agent.snapshotKnown("ns/svc"); len(got) != 0 {
		t.Fatalf("known after failed delete = %#v", got)
	}
}

func TestResolveIntentFallbacksToService(t *testing.T) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ns",
			Name:      "collector",
			Annotations: map[string]string{
				annotationExpose:       "true",
				annotationAccount:      "svc-account",
				annotationServiceName:  "svc-name",
				annotationExternalPort: "9090",
			},
		},
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 9090}}},
	}
	agent := &Agent{client: fake.NewSimpleClientset(svc)}
	ep := &corev1.Endpoints{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "collector"},
	}

	in := agent.resolveIntent(ep)
	if !in.exposed || in.account != "svc-account" || in.serviceName != "svc-name" {
		t.Fatalf("intent = %+v", in)
	}
	if in.externalPort != 9090 || in.portName != "http" {
		t.Fatalf("port intent = %+v", in)
	}
}

func TestResolveIntentIgnoresInvalidPorts(t *testing.T) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "ns",
			Name:        "svc",
			Annotations: map[string]string{annotationExternalPort: "not-a-number"},
		},
		Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "http", Port: 8080}}},
	}
	agent := &Agent{client: fake.NewSimpleClientset(svc)}
	ep := &corev1.Endpoints{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "ns",
			Name:        "svc",
			Annotations: map[string]string{annotationExpose: "true", annotationExternalPort: "also-bad"},
		},
	}

	in := agent.resolveIntent(ep)
	if !in.exposed {
		t.Fatal("endpoint annotation should expose the service")
	}
	if in.externalPort != 0 {
		t.Fatalf("externalPort = %d, want 0", in.externalPort)
	}
	// A single Service port is selected even without a pinned external port.
	if in.portName != "http" {
		t.Fatalf("portName = %q", in.portName)
	}
}

func TestResolveIntentWithoutService(t *testing.T) {
	agent := &Agent{client: fake.NewSimpleClientset()}
	ep := exposedEndpoints("ns", "manual", "10.0.0.1", 80)

	in := agent.resolveIntent(ep)
	if !in.exposed {
		t.Fatal("endpoint annotation should expose endpoints without a Service")
	}
	if in.account != "ns" || in.serviceName != "manual" {
		t.Fatalf("intent = %+v", in)
	}
	if in.portName != "" {
		t.Fatalf("portName = %q, want empty", in.portName)
	}
}

func TestResolveIntentReadsEndpointExternalPort(t *testing.T) {
	agent := &Agent{client: fake.NewSimpleClientset()}
	ep := exposedEndpoints("ns", "svc", "10.0.0.1", 80)
	ep.Annotations[annotationExternalPort] = "8443"

	in := agent.resolveIntent(ep)
	if in.externalPort != 8443 {
		t.Fatalf("externalPort = %d, want 8443", in.externalPort)
	}
}

func TestResolveIntentServiceNotExposed(t *testing.T) {
	svc := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "svc"}}
	agent := &Agent{client: fake.NewSimpleClientset(svc)}
	ep := &corev1.Endpoints{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "svc"}}

	if in := agent.resolveIntent(ep); in.exposed {
		t.Fatal("intent should not be exposed without an annotation")
	}
}

func TestSnapshotKnownReturnsCopy(t *testing.T) {
	agent := &Agent{known: map[string]map[string]Endpoint{}}
	agent.setKnown("k", map[string]Endpoint{"1.1.1.1:80": {IP: "1.1.1.1", Port: 80}})

	got := agent.snapshotKnown("k")
	got["2.2.2.2:80"] = Endpoint{IP: "2.2.2.2", Port: 80}
	delete(got, "1.1.1.1:80")

	fresh := agent.snapshotKnown("k")
	if len(fresh) != 1 {
		t.Fatalf("stored map was mutated through the snapshot: %#v", fresh)
	}
	if _, ok := fresh["1.1.1.1:80"]; !ok {
		t.Fatal("stored map lost its entry")
	}
}
