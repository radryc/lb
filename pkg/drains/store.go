// Package drains persists operator drain intent independently of the
// in-memory proxy data plane.
package drains

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rydzu/ainfra/lb/pkg/model"
)

var (
	ErrNotFound = errors.New("drain record not found")
	ErrConflict = errors.New("drain record conflict")
)

// Store is the durable operator-drain backend. Implementations must be safe for
// concurrent use.
type Store interface {
	Load(ctx context.Context) ([]model.DrainRecord, error)
	List(ctx context.Context) ([]model.DrainRecord, error)
	Put(ctx context.Context, record model.DrainRecord) (model.DrainRecord, error)
	Delete(ctx context.Context, id string) error
	Watch(ctx context.Context, onChange func([]model.DrainRecord)) error
}

// RouteID returns the stable identifier for a route drain.
func RouteID(account, service string) string {
	return "route-" + stableKey(account+"/"+service)
}

// BackendID returns the stable identifier for a backend drain.
func BackendID(account, service, ip string, port int32) string {
	return "backend-" + stableKey(fmt.Sprintf("%s/%s/%s:%d", account, service, ip, port))
}

func stableKey(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:8])
}

// Normalize fills defaults and sorts record lists.
func Normalize(records []model.DrainRecord) []model.DrainRecord {
	out := make([]model.DrainRecord, 0, len(records))
	for _, record := range records {
		if strings.TrimSpace(record.Account) == "" {
			record.Account = "default"
		}
		if record.Scope == "" {
			record.Scope = model.DrainScopeRoute
		}
		if record.ID == "" {
			if record.Scope == model.DrainScopeBackend {
				record.ID = BackendID(record.Account, record.Service, record.BackendIP, record.BackendPort)
			} else {
				record.ID = RouteID(record.Account, record.Service)
			}
		}
		out = append(out, record)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// MemoryStore is used for tests and explicit development mode.
type MemoryStore struct {
	mu      sync.RWMutex
	records map[string]model.DrainRecord
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{records: make(map[string]model.DrainRecord)}
}

func (m *MemoryStore) Load(ctx context.Context) ([]model.DrainRecord, error) {
	return m.List(ctx)
}

func (m *MemoryStore) List(context.Context) ([]model.DrainRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]model.DrainRecord, 0, len(m.records))
	for _, record := range m.records {
		out = append(out, record)
	}
	return Normalize(out), nil
}

func (m *MemoryStore) Put(_ context.Context, record model.DrainRecord) (model.DrainRecord, error) {
	record = Normalize([]model.DrainRecord{record})[0]
	if record.UpdatedAt.IsZero() {
		record.UpdatedAt = time.Now().UTC()
	}
	if record.CreatedAt.IsZero() {
		record.CreatedAt = record.UpdatedAt
	}
	m.mu.Lock()
	m.records[record.ID] = record
	m.mu.Unlock()
	return record, nil
}

func (m *MemoryStore) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.records[id]; !ok {
		return ErrNotFound
	}
	delete(m.records, id)
	return nil
}

func (m *MemoryStore) Watch(ctx context.Context, onChange func([]model.DrainRecord)) error {
	<-ctx.Done()
	return ctx.Err()
}

// Expired returns the records whose TTL has elapsed at now.
func Expired(records []model.DrainRecord, now time.Time) []model.DrainRecord {
	var out []model.DrainRecord
	for _, record := range records {
		if record.ExpiresAt != nil && !record.ExpiresAt.After(now) {
			out = append(out, record)
		}
	}
	return out
}
