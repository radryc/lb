package drains

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	kvsv1 "github.com/radryc/kvs/api/proto/kvs/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/rydzu/ainfra/lb/pkg/model"
)

// KVSConfig configures the KVS-backed drain store.
type KVSConfig struct {
	Addr    string
	Token   string
	Prefix  string
	TLS     *tls.Config
	Timeout time.Duration
}

// KVSStore stores drain records as versioned JSON files in MonoFS/KVS.
type KVSStore struct {
	client  kvsv1.KVStoreClient
	prefix  string
	timeout time.Duration
}

const defaultDrainPrefix = "/lb/operator-drains/v1"

// NewKVS dials the KVS gRPC endpoint. The connection is lazy; call Load to
// validate reachability at startup.
func NewKVS(cfg KVSConfig) (*KVSStore, error) {
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		return nil, errors.New("kvs: address is required")
	}
	prefix := strings.TrimRight(strings.TrimSpace(cfg.Prefix), "/")
	if prefix == "" {
		prefix = defaultDrainPrefix
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	opts := []grpc.DialOption{}
	if cfg.TLS != nil {
		opts = append(opts, grpc.WithTransportCredentials(credentials.NewTLS(cfg.TLS)))
	} else {
		opts = append(opts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	token := strings.TrimSpace(cfg.Token)
	opts = append(opts,
		grpc.WithUnaryInterceptor(authUnary(token)),
		grpc.WithStreamInterceptor(authStream(token)),
	)
	conn, err := grpc.NewClient(addr, opts...)
	if err != nil {
		return nil, fmt.Errorf("kvs: dial %s: %w", addr, err)
	}
	return &KVSStore{
		client:  kvsv1.NewKVStoreClient(conn),
		prefix:  prefix,
		timeout: timeout,
	}, nil
}

func authUnary(token string) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		if token != "" {
			ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
		}
		return invoker(ctx, method, req, reply, cc, opts...)
	}
}

func authStream(token string) grpc.StreamClientInterceptor {
	return func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		if token != "" {
			ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
		}
		return streamer(ctx, desc, cc, method, opts...)
	}
}

func (s *KVSStore) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, s.timeout)
}

func (s *KVSStore) path(record model.DrainRecord) string {
	if record.Scope == model.DrainScopeBackend {
		return s.prefix + "/backends/" + record.ID + ".json"
	}
	return s.prefix + "/routes/" + record.ID + ".json"
}

// Load returns every persisted drain record.
func (s *KVSStore) Load(ctx context.Context) ([]model.DrainRecord, error) {
	return s.List(ctx)
}

// List reads route and backend records under the configured prefix.
func (s *KVSStore) List(ctx context.Context) ([]model.DrainRecord, error) {
	ctx, cancel := s.withTimeout(ctx)
	defer cancel()
	var records []model.DrainRecord
	for _, dir := range []string{s.prefix + "/routes", s.prefix + "/backends"} {
		resp, err := s.client.ListDir(ctx, &kvsv1.ListDirRequest{LogicalDir: dir})
		if err != nil {
			if status.Code(err) == codes.NotFound {
				continue
			}
			return nil, fmt.Errorf("kvs: list %s: %w", dir, err)
		}
		for _, entry := range resp.GetEntries() {
			if entry.GetIsDir() || !strings.HasSuffix(entry.GetName(), ".json") {
				continue
			}
			path := dir + "/" + entry.GetName()
			read, err := s.client.ReadFile(ctx, &kvsv1.ReadFileRequest{LogicalPath: path})
			if err != nil {
				if status.Code(err) == codes.NotFound {
					continue
				}
				return nil, fmt.Errorf("kvs: read %s: %w", path, err)
			}
			var record model.DrainRecord
			if err := json.Unmarshal(read.GetContent(), &record); err != nil {
				return nil, fmt.Errorf("kvs: decode %s: %w", path, err)
			}
			records = append(records, record)
		}
	}
	return Normalize(records), nil
}

// Put writes a drain record using compare-and-swap. It retries a small number
// of conflicts and returns ErrConflict when the record keeps changing.
func (s *KVSStore) Put(ctx context.Context, record model.DrainRecord) (model.DrainRecord, error) {
	record = Normalize([]model.DrainRecord{record})[0]
	now := time.Now().UTC()
	if record.CreatedAt.IsZero() {
		record.CreatedAt = now
	}
	record.UpdatedAt = now
	content, err := json.Marshal(record)
	if err != nil {
		return model.DrainRecord{}, fmt.Errorf("kvs: encode drain: %w", err)
	}
	path := s.path(record)
	for attempt := 0; attempt < 4; attempt++ {
		expected, err := s.version(ctx, path)
		if errors.Is(err, ErrNotFound) {
			expected = "absent"
		} else if err != nil {
			return model.DrainRecord{}, err
		}
		request := &kvsv1.UpsertFilesRequest{
			Writes: []*kvsv1.PathWrite{{
				LogicalPath:       path,
				Content:           content,
				ExpectedVersionId: expected,
			}},
			Context: &kvsv1.MutationContext{
				PrincipalId: record.Actor,
				Reason:      record.Reason,
			},
		}
		ctxCall, cancel := s.withTimeout(ctx)
		_, err = s.client.UpsertFiles(ctxCall, request)
		cancel()
		if err == nil {
			return record, nil
		}
		if status.Code(err) != codes.Aborted {
			return model.DrainRecord{}, fmt.Errorf("kvs: put %s: %w", path, err)
		}
	}
	return model.DrainRecord{}, ErrConflict
}

// Delete removes a drain record. Missing records are treated as already
// restored. Deletes use the version read from Stat so a concurrent update is
// not clobbered; a small number of conflicts are retried.
func (s *KVSStore) Delete(ctx context.Context, id string) error {
	for _, dir := range []string{s.prefix + "/routes", s.prefix + "/backends"} {
		path := dir + "/" + id + ".json"
		conflicted := false
		for attempt := 0; attempt < 4; attempt++ {
			expected, err := s.version(ctx, path)
			if errors.Is(err, ErrNotFound) {
				conflicted = false
				break
			}
			if err != nil {
				return err
			}
			ctxCall, cancel := s.withTimeout(ctx)
			_, err = s.client.DeletePaths(ctxCall, &kvsv1.DeletePathsRequest{
				Deletes: []*kvsv1.PathDelete{{LogicalPath: path, ExpectedVersionId: expected}},
				Context: &kvsv1.MutationContext{Reason: "operator restore"},
			})
			cancel()
			if err == nil || status.Code(err) == codes.NotFound {
				return nil
			}
			if status.Code(err) == codes.Aborted {
				conflicted = true
				continue
			}
			return fmt.Errorf("kvs: delete %s: %w", path, err)
		}
		if conflicted {
			return ErrConflict
		}
	}
	return nil
}

func (s *KVSStore) version(ctx context.Context, path string) (string, error) {
	ctxCall, cancel := s.withTimeout(ctx)
	defer cancel()
	resp, err := s.client.Stat(ctxCall, &kvsv1.StatRequest{LogicalPath: path})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("kvs: stat %s: %w", path, err)
	}
	return resp.GetInfo().GetVersionId(), nil
}

// Watch streams KVS changes and calls onChange with a fresh list.
func (s *KVSStore) Watch(ctx context.Context, onChange func([]model.DrainRecord)) error {
	stream, err := s.client.Watch(ctx, &kvsv1.WatchRequest{Prefixes: []string{s.prefix + "/"}})
	if err != nil {
		return fmt.Errorf("kvs: watch: %w", err)
	}
	for {
		_, err := stream.Recv()
		if err != nil {
			return err
		}
		records, listErr := s.List(ctx)
		if listErr != nil {
			return listErr
		}
		onChange(records)
	}
}
