package proxy

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rydzu/ainfra/lb/pkg/model"
)

var (
	// ErrRouteNotFound is returned when no listener exists for an external port.
	ErrRouteNotFound = errors.New("route not found")
	// ErrBackendNotFound is returned when a backend is not attached to a route.
	ErrBackendNotFound = errors.New("backend not found")
	// ErrDataPlaneUnavailable is returned by control endpoints when the process
	// runs a registry without a proxy engine attached.
	ErrDataPlaneUnavailable = errors.New("data plane not attached")
)

// recordDial stores a dial latency sample for the in-process p95 shown by the
// operator dashboard. It is deliberately bounded: Prometheus remains the
// long-term source of truth.
func (e *Engine) recordDial(d time.Duration) {
	if e == nil || d < 0 {
		return
	}
	ms := float64(d) / float64(time.Millisecond)
	e.latencyMu.Lock()
	defer e.latencyMu.Unlock()
	e.latencySamples[e.latencyNext] = ms
	e.latencyNext = (e.latencyNext + 1) % len(e.latencySamples)
	if e.latencyCount < len(e.latencySamples) {
		e.latencyCount++
	}
}

func (e *Engine) p95DialMs() float64 {
	if e == nil {
		return 0
	}
	e.latencyMu.Lock()
	n := e.latencyCount
	values := make([]float64, n)
	copy(values, e.latencySamples[:n])
	e.latencyMu.Unlock()
	if len(values) == 0 {
		return 0
	}
	sort.Float64s(values)
	idx := int(float64(len(values)) * 0.95)
	if idx >= len(values) {
		idx = len(values) - 1
	}
	return values[idx]
}

// SnapshotStats returns a point-in-time copy of route/backend data-plane state.
// It is safe to call concurrently with syncState and active connections.
func (e *Engine) SnapshotStats() model.EdgeStats {
	if e == nil {
		return model.EdgeStats{GeneratedAt: time.Now().UTC()}
	}

	e.mu.RLock()
	listeners := make(map[int32]*listenerInstance, len(e.listeners))
	for port, li := range e.listeners {
		listeners[port] = li
	}
	tlsEnabled := e.serverTLS != nil
	e.mu.RUnlock()

	routes := make([]model.RouteStats, 0, len(listeners))
	var activeTotal int64
	var healthyTotal, backendTotal int

	for port, li := range listeners {
		li.mu.RLock()
		backends := make([]model.BackendStats, 0, len(li.backends))
		var routeActive int64
		healthy := 0
		for _, b := range li.backends {
			state := b.stateLabel()
			if state == "active" {
				healthy++
			}
			active := b.activeConns.Load()
			routeActive += active
			backends = append(backends, model.BackendStats{
				TargetIP:            b.ip,
				TargetPort:          b.port,
				State:               state,
				ActiveConnections:   active,
				ConsecutiveFailures: b.consecFailure.Load(),
				OperatorDrained:     b.isOperatorDrained(),
			})
		}
		li.mu.RUnlock()

		sort.Slice(backends, func(i, j int) bool {
			if backends[i].TargetIP == backends[j].TargetIP {
				return backends[i].TargetPort < backends[j].TargetPort
			}
			return backends[i].TargetIP < backends[j].TargetIP
		})
		health := routeHealth(backends)
		routes = append(routes, model.RouteStats{
			ExternalPort:      port,
			ActiveConnections: routeActive,
			Health:            health,
			OperatorDrained:   li.operatorDrained.Load(),
			TLS:               tlsEnabled,
			Backends:          backends,
		})
		activeTotal += routeActive
		healthyTotal += healthy
		backendTotal += len(backends)
	}

	sort.Slice(routes, func(i, j int) bool { return routes[i].ExternalPort < routes[j].ExternalPort })
	return model.EdgeStats{
		GeneratedAt:       time.Now().UTC(),
		Routes:            routes,
		ActiveConnections: activeTotal,
		HealthyBackends:   healthyTotal,
		TotalBackends:     backendTotal,
		P95DialMs:         e.p95DialMs(),
	}
}

func routeHealth(backends []model.BackendStats) string {
	if len(backends) == 0 {
		return "down"
	}
	healthy, draining, unhealthy := 0, 0, 0
	for _, b := range backends {
		switch b.State {
		case "active":
			healthy++
		case "draining":
			draining++
		case "unhealthy":
			unhealthy++
		}
	}
	switch {
	case healthy == len(backends):
		return "healthy"
	case healthy == 0 && draining == len(backends):
		return "draining"
	case healthy == 0 && unhealthy > 0:
		return "down"
	case healthy == 0:
		return "down"
	default:
		return "degraded"
	}
}

// DrainRoute stops new connections from selecting any backend on a route while
// keeping the backends registered so they can be restored.
func (e *Engine) DrainRoute(port int32) error {
	li := e.listener(port)
	if li == nil {
		return ErrRouteNotFound
	}
	li.operatorDrained.Store(true)
	li.mu.Lock()
	defer li.mu.Unlock()
	for _, b := range li.backends {
		if b.shouldRemoveWhenIdle() {
			continue
		}
		b.setOperatorDrained(true)
	}
	e.metrics.addOperatorDrain(context.Background(), "route", strconv.Itoa(int(port)), "")
	return nil
}

// RestoreRoute clears operator drains and makes every registered backend
// eligible again. Backends already removed from the registry are left alone.
func (e *Engine) RestoreRoute(port int32) error {
	li := e.listener(port)
	if li == nil {
		return ErrRouteNotFound
	}
	li.operatorDrained.Store(false)
	li.mu.Lock()
	defer li.mu.Unlock()
	for _, b := range li.backends {
		if b.shouldRemoveWhenIdle() {
			continue
		}
		b.setOperatorDrained(false)
	}
	e.metrics.addOperatorRestore(context.Background(), "route", strconv.Itoa(int(port)), "")
	return nil
}

// DrainBackend stops new connections from selecting one backend.
func (e *Engine) DrainBackend(port int32, ip string, backendPort int32) error {
	li, b := e.backend(port, ip, backendPort)
	if li == nil {
		return ErrRouteNotFound
	}
	if b == nil {
		return ErrBackendNotFound
	}
	li.mu.Lock()
	defer li.mu.Unlock()
	if b.shouldRemoveWhenIdle() {
		return ErrBackendNotFound
	}
	b.setOperatorDrained(true)
	e.metrics.addOperatorDrain(context.Background(), "backend", strconv.Itoa(int(port)), ip+":"+strconv.Itoa(int(backendPort)))
	return nil
}

// RestoreBackend clears an operator drain for one backend.
func (e *Engine) RestoreBackend(port int32, ip string, backendPort int32) error {
	li, b := e.backend(port, ip, backendPort)
	if li == nil {
		return ErrRouteNotFound
	}
	if b == nil {
		return ErrBackendNotFound
	}
	li.mu.Lock()
	defer li.mu.Unlock()
	if b.shouldRemoveWhenIdle() {
		return ErrBackendNotFound
	}
	b.setOperatorDrained(false)
	e.metrics.addOperatorRestore(context.Background(), "backend", strconv.Itoa(int(port)), ip+":"+strconv.Itoa(int(backendPort)))
	return nil
}

func (e *Engine) listener(port int32) *listenerInstance {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.listeners[port]
}

func (e *Engine) backend(port int32, ip string, backendPort int32) (*listenerInstance, *backend) {
	li := e.listener(port)
	if li == nil {
		return nil, nil
	}
	key := backendMapKey(ip, backendPort)
	li.mu.RLock()
	defer li.mu.RUnlock()
	return li, li.backends[key]
}

// SetDrainRecords installs the durable operator-drain records. Once set, sync
// treats the record set as authoritative and restores drains that no longer
// have a record. Passing nil clears all records.
func (e *Engine) SetDrainRecords(records []model.DrainRecord) {
	copied := append([]model.DrainRecord(nil), records...)
	e.drainMu.Lock()
	e.drainRecords = copied
	e.drainAuthoritative = true
	e.drainMu.Unlock()
	e.applyDrainRecords()
}

// DrainRecordsAuthoritative reports whether a durable store has supplied the
// current drain set.
func (e *Engine) DrainRecordsAuthoritative() bool {
	e.drainMu.RLock()
	defer e.drainMu.RUnlock()
	return e.drainAuthoritative
}

func (e *Engine) routeDrain(account, service string, port int32) (drained bool, authoritative bool) {
	e.drainMu.RLock()
	defer e.drainMu.RUnlock()
	if !e.drainAuthoritative {
		return false, false
	}
	now := time.Now().UTC()
	for _, record := range e.drainRecords {
		if record.Scope != model.DrainScopeRoute {
			continue
		}
		if record.ExpiresAt != nil && !record.ExpiresAt.After(now) {
			continue
		}
		if record.ExternalPort > 0 && record.ExternalPort == port {
			return true, true
		}
		if strings.TrimSpace(service) != "" && record.Service == service && (record.Account == "" || record.Account == account || account == "") {
			return true, true
		}
	}
	return false, true
}

func (e *Engine) backendDrain(account, service, ip string, port int32) (drained bool, authoritative bool) {
	e.drainMu.RLock()
	defer e.drainMu.RUnlock()
	if !e.drainAuthoritative {
		return false, false
	}
	now := time.Now().UTC()
	for _, record := range e.drainRecords {
		if record.Scope != model.DrainScopeBackend {
			continue
		}
		if record.ExpiresAt != nil && !record.ExpiresAt.After(now) {
			continue
		}
		if record.BackendIP != ip || record.BackendPort != port {
			continue
		}
		if strings.TrimSpace(service) != "" && record.Service == service && (record.Account == "" || record.Account == account || account == "") {
			return true, true
		}
		if strings.TrimSpace(service) == "" && record.ExternalPort == port {
			return true, true
		}
	}
	return false, true
}

func (e *Engine) applyDrainRecords() {
	e.mu.RLock()
	listeners := make([]*listenerInstance, 0, len(e.listeners))
	for _, li := range e.listeners {
		listeners = append(listeners, li)
	}
	e.mu.RUnlock()
	for _, li := range listeners {
		routeDrained, routeAuthoritative := e.routeDrain(li.account, li.serviceName, li.externalPort)
		li.mu.Lock()
		if routeAuthoritative {
			li.operatorDrained.Store(routeDrained)
		}
		for _, b := range li.backends {
			backendDrained, backendAuthoritative := e.backendDrain(li.account, li.serviceName, b.ip, b.port)
			if !routeAuthoritative && !backendAuthoritative {
				continue
			}
			if b.shouldRemoveWhenIdle() {
				continue
			}
			switch {
			case routeDrained:
				b.setOperatorDrained(true)
			case backendAuthoritative:
				b.setOperatorDrained(backendDrained)
			case routeAuthoritative:
				b.setOperatorDrained(false)
			}
		}
		li.mu.Unlock()
	}
}
