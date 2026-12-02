package registry

import (
	"testing"

	"github.com/rydzu/ainfra/lb/pkg/pb"
)

func TestNewStateBounds(t *testing.T) {
	t.Parallel()

	state := NewState(0, 0)
	if state.minExternalPort != 10000 || state.maxExternalPort != 60000 {
		t.Fatalf("defaults = %d..%d", state.minExternalPort, state.maxExternalPort)
	}
	state = NewState(5000, 4000)
	if state.maxExternalPort != 60000 {
		t.Fatalf("max = %d", state.maxExternalPort)
	}
	state = NewState(100, 200)
	if state.minExternalPort != 100 || state.maxExternalPort != 200 {
		t.Fatalf("bounds = %d..%d", state.minExternalPort, state.maxExternalPort)
	}
}

func TestRegisterAndSnapshot(t *testing.T) {
	t.Parallel()

	state := NewState(10000, 10010)
	port, err := state.Register(&pb.RegisterServiceRequest{
		ServiceName: "api", TargetIp: "10.0.0.1", TargetPort: 8080,
	})
	if err != nil || port != 10000 {
		t.Fatalf("Register = %d, %v", port, err)
	}
	port2, err := state.Register(&pb.RegisterServiceRequest{
		Account: "acct", ServiceName: "api", TargetIp: "10.0.0.2", TargetPort: 8081,
	})
	if err != nil || port2 != 10001 {
		t.Fatalf("second Register = %d, %v", port2, err)
	}
	// Adding another backend to the same service reuses the port.
	again, err := state.Register(&pb.RegisterServiceRequest{
		ServiceName: "api", TargetIp: "10.0.0.1", TargetPort: 8082,
	})
	if err != nil || again != 10000 {
		t.Fatalf("same service = %d, %v", again, err)
	}

	snap := state.Snapshot()
	if len(snap.Services) != 2 {
		t.Fatalf("services = %d", len(snap.Services))
	}
	if snap.Services[0].Account != "acct" || snap.Services[1].Account != "default" {
		t.Fatalf("sort order = %+v", snap.Services)
	}
	if len(snap.Services[1].Backends) != 2 {
		t.Fatalf("backends = %+v", snap.Services[1].Backends)
	}
	if snap.Services[1].Backends[0].TargetPort != 8080 || snap.Services[1].Backends[1].TargetPort != 8082 {
		t.Fatalf("backend sort = %+v", snap.Services[1].Backends)
	}

	list := state.ListResponse()
	if len(list.Services) != 2 || len(list.Services[1].Backends) != 2 {
		t.Fatalf("list = %+v", list)
	}
}

func TestRegisterValidation(t *testing.T) {
	t.Parallel()

	state := NewState(10000, 10010)
	tests := []*pb.RegisterServiceRequest{
		{TargetIp: "1.1.1.1", TargetPort: 1},
		{ServiceName: "api", TargetPort: 1},
		{ServiceName: "api", TargetIp: "1.1.1.1"},
	}
	for _, req := range tests {
		if _, err := state.Register(req); err == nil {
			t.Fatalf("Register accepted %+v", req)
		}
	}
}

func TestRegisterRequestedPortsAndConflicts(t *testing.T) {
	t.Parallel()

	state := NewState(10000, 10010)
	if _, err := state.Register(&pb.RegisterServiceRequest{
		ServiceName: "api", TargetIp: "1.1.1.1", TargetPort: 1, RequestedExternalPort: 20000,
	}); err != nil {
		t.Fatalf("requested port: %v", err)
	}
	if _, err := state.Register(&pb.RegisterServiceRequest{
		ServiceName: "api", TargetIp: "1.1.1.2", TargetPort: 1, RequestedExternalPort: 20001,
	}); err == nil {
		t.Fatal("Register accepted a conflicting pin")
	}
	if _, err := state.Register(&pb.RegisterServiceRequest{
		ServiceName: "web", TargetIp: "1.1.1.1", TargetPort: 1, RequestedExternalPort: 20000,
	}); err == nil {
		t.Fatal("Register reused a reserved port")
	}
	if _, err := state.Register(&pb.RegisterServiceRequest{
		ServiceName: "bad", TargetIp: "1.1.1.1", TargetPort: 1, RequestedExternalPort: 70000,
	}); err == nil {
		t.Fatal("Register accepted an out-of-range port")
	}
}

func TestRegisterExhaustsPorts(t *testing.T) {
	t.Parallel()

	state := NewState(10000, 10000)
	if _, err := state.Register(&pb.RegisterServiceRequest{ServiceName: "one", TargetIp: "1.1.1.1", TargetPort: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := state.Register(&pb.RegisterServiceRequest{ServiceName: "two", TargetIp: "1.1.1.1", TargetPort: 1}); err == nil {
		t.Fatal("Register allocated beyond max port")
	}
}

func TestSeed(t *testing.T) {
	t.Parallel()

	state := NewState(10000, 10010)
	if err := state.Seed("", "api", "tcp", "desc", 0, "1.1.1.1", 80); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if err := state.Seed("", "api", "tcp", "desc2", 0, "1.1.1.2", 80); err != nil {
		t.Fatalf("Seed add backend: %v", err)
	}
	snap := state.Snapshot()
	if len(snap.Services) != 1 || snap.Services[0].Account != "default" {
		t.Fatalf("snapshot = %+v", snap)
	}
	if snap.Services[0].Protocol != "tcp" || snap.Services[0].Description != "desc" {
		t.Fatalf("metadata = %+v", snap.Services[0])
	}
	if len(snap.Services[0].Backends) != 2 {
		t.Fatalf("backends = %+v", snap.Services[0].Backends)
	}
	if err := state.Seed("", "api", "tcp", "", 10001, "1.1.1.3", 80); err == nil {
		t.Fatal("Seed accepted a conflicting pin")
	}

	for _, bad := range []struct {
		account, service, ip string
		port                 int32
	}{
		{"", "", "1.1.1.1", 80},
		{"", "api", "", 80},
		{"", "api", "1.1.1.1", 0},
	} {
		if err := state.Seed(bad.account, bad.service, "", "", 0, bad.ip, bad.port); err == nil {
			t.Fatalf("Seed accepted %+v", bad)
		}
	}
}

func TestDeregister(t *testing.T) {
	t.Parallel()

	state := NewState(10000, 10010)
	_, _ = state.Register(&pb.RegisterServiceRequest{ServiceName: "api", TargetIp: "1.1.1.1", TargetPort: 80})
	_, _ = state.Register(&pb.RegisterServiceRequest{ServiceName: "api", TargetIp: "1.1.1.2", TargetPort: 80})
	_, _ = state.Register(&pb.RegisterServiceRequest{ServiceName: "api", TargetIp: "1.1.1.3", TargetPort: 80})

	if removed, err := state.Deregister(&pb.DeregisterServiceRequest{ServiceName: "api", TargetIp: "1.1.1.1", TargetPort: 80}); err != nil || !removed {
		t.Fatalf("Deregister specific = %v, %v", removed, err)
	}
	if removed, _ := state.Deregister(&pb.DeregisterServiceRequest{ServiceName: "api", TargetIp: "1.1.1.2"}); !removed {
		t.Fatal("Deregister by IP returned false")
	}
	if removed, _ := state.Deregister(&pb.DeregisterServiceRequest{ServiceName: "api", TargetIp: "9.9.9.9"}); removed {
		t.Fatal("Deregister removed a missing backend")
	}
	if removed, _ := state.Deregister(&pb.DeregisterServiceRequest{ServiceName: "missing", TargetIp: "1.1.1.1"}); removed {
		t.Fatal("Deregister removed a missing service")
	}
	if removed, _ := state.Deregister(&pb.DeregisterServiceRequest{ServiceName: "api", TargetIp: "1.1.1.3"}); !removed {
		t.Fatal("Deregister last backend returned false")
	}
	if len(state.Snapshot().Services) != 0 {
		t.Fatal("empty service was not deleted")
	}

	// The freed port is reusable.
	if port, err := state.Register(&pb.RegisterServiceRequest{ServiceName: "new", TargetIp: "1.1.1.1", TargetPort: 80}); err != nil || port != 10000 {
		t.Fatalf("port was not reused: %d, %v", port, err)
	}

	for _, req := range []*pb.DeregisterServiceRequest{
		{TargetIp: "1.1.1.1"},
		{ServiceName: "api"},
	} {
		if _, err := state.Deregister(req); err == nil {
			t.Fatalf("Deregister accepted %+v", req)
		}
	}
}

func TestServiceKeyDefaultAccount(t *testing.T) {
	t.Parallel()

	if got := serviceKey("", "api"); got != "default/api" {
		t.Fatalf("serviceKey = %q", got)
	}
	if got := serviceKey("acct", "api"); got != "acct/api" {
		t.Fatalf("serviceKey = %q", got)
	}
}
