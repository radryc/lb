package registry

import (
	"testing"

	"github.com/rydzu/ainfra/lb/pkg/pb"
)

func TestSeedReservePortConflict(t *testing.T) {
	state := NewState(10000, 10010)
	if err := state.Seed("acct", "first", "tcp", "", 10000, "1.1.1.1", 80); err != nil {
		t.Fatalf("Seed first: %v", err)
	}
	// A different service requesting the same pinned port hits reservePortLocked
	// before the record already exists.
	if err := state.Seed("acct", "second", "tcp", "", 10000, "1.1.1.2", 80); err == nil {
		t.Fatal("Seed accepted a port already reserved by another service")
	}
}

func TestSnapshotSortsSameAccountByName(t *testing.T) {
	state := NewState(10000, 10010)
	if err := state.Seed("acct", "zeta", "tcp", "", 0, "1.1.1.1", 80); err != nil {
		t.Fatalf("Seed zeta: %v", err)
	}
	if err := state.Seed("acct", "alpha", "tcp", "", 0, "1.1.1.2", 80); err != nil {
		t.Fatalf("Seed alpha: %v", err)
	}
	// A second, distinct account still sorts before or after by account, so add
	// a default-account service to exercise that branch too.
	if err := state.Seed("", "beta", "tcp", "", 0, "1.1.1.3", 80); err != nil {
		t.Fatalf("Seed beta: %v", err)
	}

	snap := state.Snapshot()
	if len(snap.Services) != 3 {
		t.Fatalf("services = %d", len(snap.Services))
	}
	if snap.Services[0].Account != "acct" || snap.Services[0].ServiceName != "alpha" {
		t.Fatalf("first service = %+v", snap.Services[0])
	}
	if snap.Services[1].Account != "acct" || snap.Services[1].ServiceName != "zeta" {
		t.Fatalf("second service = %+v", snap.Services[1])
	}
	if snap.Services[2].Account != "default" || snap.Services[2].ServiceName != "beta" {
		t.Fatalf("third service = %+v", snap.Services[2])
	}
}

func TestReservePortLockedWrapsAround(t *testing.T) {
	state := NewState(10000, 10005)
	// Simulate a probe that has run past maxExternalPort with a hole below it.
	state.usedPorts[10000] = "acct/one"
	state.usedPorts[10003] = "acct/two"
	state.usedPorts[10005] = "acct/three"
	state.nextAllocProbe = 10006

	port, err := state.reservePortLocked("acct/new", 0)
	if err != nil {
		t.Fatalf("reservePortLocked: %v", err)
	}
	if port != 10001 {
		t.Fatalf("wrapped allocation = %d, want 10001", port)
	}
	if state.nextAllocProbe != 10002 {
		t.Fatalf("nextAllocProbe = %d, want 10002", state.nextAllocProbe)
	}

	// Filling every remaining hole yields the exhaustion error.
	if _, err := state.ReserveForTest("acct/a"); err != nil {
		t.Fatalf("fill 10002: %v", err)
	}
	if _, err := state.ReserveForTest("acct/b"); err != nil {
		t.Fatalf("fill 10004: %v", err)
	}
	if _, err := state.ReserveForTest("acct/c"); err == nil {
		t.Fatal("expected port exhaustion")
	}
}

// ReserveForTest is a small helper that allocates through the public Register
// path while pinning the account so the service key is unique.
func (s *State) ReserveForTest(name string) (int32, error) {
	return s.Register(&pb.RegisterServiceRequest{Account: "wrap", ServiceName: name, TargetIp: "1.1.1.1", TargetPort: 1})
}
