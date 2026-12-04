package drains

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	kvsv1 "github.com/radryc/kvs/api/proto/kvs/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rydzu/ainfra/lb/pkg/model"
)

type fakeKVS struct {
	kvsv1.UnimplementedKVStoreServer
	mu              sync.Mutex
	files           map[string]fakeFile
	version         int
	upsertConflicts int
	deleteConflicts int
}

type fakeFile struct {
	content []byte
	version string
}

func newFakeKVS() *fakeKVS { return &fakeKVS{files: make(map[string]fakeFile)} }

func (f *fakeKVS) ReadFile(_ context.Context, req *kvsv1.ReadFileRequest) (*kvsv1.ReadFileResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.files[req.GetLogicalPath()]
	if !ok {
		return nil, status.Error(codes.NotFound, "not found")
	}
	return &kvsv1.ReadFileResponse{Content: file.content, Version: &kvsv1.FileVersion{VersionId: file.version}}, nil
}

func (f *fakeKVS) Stat(_ context.Context, req *kvsv1.StatRequest) (*kvsv1.StatResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.files[req.GetLogicalPath()]
	if !ok {
		return nil, status.Error(codes.NotFound, "not found")
	}
	return &kvsv1.StatResponse{Info: &kvsv1.FileInfo{Path: req.GetLogicalPath(), VersionId: file.version, Size: int64(len(file.content))}}, nil
}

func (f *fakeKVS) ListDir(_ context.Context, req *kvsv1.ListDirRequest) (*kvsv1.ListDirResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prefix := strings.TrimSuffix(req.GetLogicalDir(), "/") + "/"
	var entries []*kvsv1.DirEntry
	for path := range f.files {
		if !strings.HasPrefix(path, prefix) {
			continue
		}
		name := strings.TrimPrefix(path, prefix)
		if strings.Contains(name, "/") {
			continue
		}
		entries = append(entries, &kvsv1.DirEntry{Name: name})
	}
	return &kvsv1.ListDirResponse{Entries: entries}, nil
}

func (f *fakeKVS) UpsertFiles(_ context.Context, req *kvsv1.UpsertFilesRequest) (*kvsv1.BatchRevision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.upsertConflicts > 0 {
		f.upsertConflicts--
		return nil, status.Error(codes.Aborted, "version conflict")
	}
	for _, write := range req.GetWrites() {
		current, exists := f.files[write.GetLogicalPath()]
		expected := write.GetExpectedVersionId()
		switch {
		case expected == "absent" && exists:
			return nil, status.Error(codes.Aborted, "already exists")
		case expected != "" && expected != "absent" && (!exists || current.version != expected):
			return nil, status.Error(codes.Aborted, "version conflict")
		}
		f.version++
		f.files[write.GetLogicalPath()] = fakeFile{content: write.GetContent(), version: "v" + strconv.Itoa(f.version)}
	}
	return &kvsv1.BatchRevision{}, nil
}

func (f *fakeKVS) DeletePaths(_ context.Context, req *kvsv1.DeletePathsRequest) (*kvsv1.BatchRevision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.deleteConflicts > 0 {
		f.deleteConflicts--
		return nil, status.Error(codes.Aborted, "version conflict")
	}
	for _, del := range req.GetDeletes() {
		current, exists := f.files[del.GetLogicalPath()]
		if !exists {
			return nil, status.Error(codes.NotFound, "not found")
		}
		if expected := del.GetExpectedVersionId(); expected != "" && expected != current.version {
			return nil, status.Error(codes.Aborted, "version conflict")
		}
		delete(f.files, del.GetLogicalPath())
	}
	return &kvsv1.BatchRevision{}, nil
}

func (f *fakeKVS) Watch(_ *kvsv1.WatchRequest, stream kvsv1.KVStore_WatchServer) error {
	if err := stream.Send(&kvsv1.WatchResponse{}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

func startFakeKVS(t *testing.T) (string, *fakeKVS) {
	t.Helper()
	fake := newFakeKVS()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer()
	kvsv1.RegisterKVStoreServer(srv, fake)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String(), fake
}

func TestKVSStoreRoundTrip(t *testing.T) {
	addr, _ := startFakeKVS(t)
	store, err := NewKVS(KVSConfig{Addr: addr, Prefix: "/lb/test-drains", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("NewKVS: %v", err)
	}
	ctx := context.Background()
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	route, err := store.Put(ctx, model.DrainRecord{
		Scope: model.DrainScopeRoute, Account: "acct", Service: "api", ExternalPort: 443,
		Reason: "maintenance", Actor: "alice", ExpiresAt: &expires,
	})
	if err != nil {
		t.Fatalf("Put route: %v", err)
	}
	if route.ID == "" {
		t.Fatal("Put did not assign an ID")
	}
	backend, err := store.Put(ctx, model.DrainRecord{
		Scope: model.DrainScopeBackend, Account: "acct", Service: "api", ExternalPort: 443,
		BackendIP: "10.0.0.1", BackendPort: 8080, Reason: "node drain", Actor: "alice",
	})
	if err != nil {
		t.Fatalf("Put backend: %v", err)
	}
	records, err := store.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("records = %+v", records)
	}
	if err := store.Delete(ctx, route.ID); err != nil {
		t.Fatalf("Delete route: %v", err)
	}
	if err := store.Delete(ctx, backend.ID); err != nil {
		t.Fatalf("Delete backend: %v", err)
	}
	records, err = store.List(ctx)
	if err != nil {
		t.Fatalf("List after delete: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("records after delete = %+v", records)
	}
}

func TestKVSStorePutRetriesConflict(t *testing.T) {
	addr, fake := startFakeKVS(t)
	store, err := NewKVS(KVSConfig{Addr: addr, Prefix: "/lb/test-drains", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("NewKVS: %v", err)
	}
	fake.upsertConflicts = 1
	if _, err := store.Put(context.Background(), model.DrainRecord{
		Scope: model.DrainScopeRoute, Account: "acct", Service: "api", ExternalPort: 443,
	}); err != nil {
		t.Fatalf("Put after one conflict: %v", err)
	}
	fake.upsertConflicts = 4
	if _, err := store.Put(context.Background(), model.DrainRecord{
		Scope: model.DrainScopeRoute, Account: "acct", Service: "web", ExternalPort: 80,
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("Put persistent conflict = %v, want ErrConflict", err)
	}
}

func TestKVSStoreWatch(t *testing.T) {
	addr, _ := startFakeKVS(t)
	store, err := NewKVS(KVSConfig{Addr: addr, Prefix: "/lb/test-drains", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("NewKVS: %v", err)
	}
	if _, err := store.Put(context.Background(), model.DrainRecord{
		Scope: model.DrainScopeRoute, Account: "acct", Service: "api", ExternalPort: 443,
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan []model.DrainRecord, 1)
	errCh := make(chan error, 1)
	go func() { errCh <- store.Watch(ctx, func(records []model.DrainRecord) { got <- records }) }()
	select {
	case records := <-got:
		if len(records) != 1 || records[0].Service != "api" {
			t.Fatalf("watch records = %+v", records)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watch did not deliver a change")
	}
	cancel()
	<-errCh
}

func TestKVSStoreDeleteRetriesConflict(t *testing.T) {
	addr, fake := startFakeKVS(t)
	store, err := NewKVS(KVSConfig{Addr: addr, Prefix: "/lb/test-drains", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("NewKVS: %v", err)
	}
	record, err := store.Put(context.Background(), model.DrainRecord{
		Scope: model.DrainScopeRoute, Account: "acct", Service: "api", ExternalPort: 443,
	})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	fake.deleteConflicts = 1
	if err := store.Delete(context.Background(), record.ID); err != nil {
		t.Fatalf("Delete after one conflict: %v", err)
	}
	if _, err := store.Put(context.Background(), model.DrainRecord{
		Scope: model.DrainScopeRoute, Account: "acct", Service: "web", ExternalPort: 80,
	}); err != nil {
		t.Fatalf("Put again: %v", err)
	}
	fake.deleteConflicts = 4
	if err := store.Delete(context.Background(), RouteID("acct", "web")); !errors.Is(err, ErrConflict) {
		t.Fatalf("Delete persistent conflict = %v, want ErrConflict", err)
	}
}
