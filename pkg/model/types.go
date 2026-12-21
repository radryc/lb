package model

import "time"

type Backend struct {
	TargetIP   string `json:"target_ip"`
	TargetPort int32  `json:"target_port"`
}

type ServiceRoute struct {
	Account      string    `json:"account"`
	ServiceName  string    `json:"service_name"`
	Protocol     string    `json:"protocol,omitempty"`
	Description  string    `json:"description,omitempty"`
	ExternalPort int32     `json:"external_port"`
	Backends     []Backend `json:"backends"`
}

type Snapshot struct {
	Services []ServiceRoute `json:"services"`
}

// EdgeStats is the read model exposed by the edge registry HTTP API for the
// operator dashboard and lbctl. Routes are merged with the registry snapshot
// by the HTTP layer; the proxy engine fills data-plane fields.
type EdgeStats struct {
	GeneratedAt       time.Time    `json:"generated_at"`
	Routes            []RouteStats `json:"routes"`
	ActiveConnections int64        `json:"active_connections"`
	HealthyBackends   int          `json:"healthy_backends"`
	TotalBackends     int          `json:"total_backends"`
	P95DialMs         float64      `json:"p95_dial_ms"`
}

type RouteStats struct {
	ExternalPort      int32          `json:"external_port"`
	ActiveConnections int64          `json:"active_connections"`
	Health            string         `json:"health"`
	OperatorDrained   bool           `json:"operator_drained"`
	TLS               bool           `json:"tls,omitempty"`
	Backends          []BackendStats `json:"backends"`
}

type BackendStats struct {
	TargetIP            string `json:"target_ip"`
	TargetPort          int32  `json:"target_port"`
	State               string `json:"state"`
	ActiveConnections   int64  `json:"active_connections"`
	ConsecutiveFailures int32  `json:"consecutive_failures"`
	OperatorDrained     bool   `json:"operator_drained"`
}

// RouteStatsResponse is the API shape returned by /api/overview. It joins the
// registry-owned route metadata with the engine-owned data-plane stats.
type RouteStatsResponse struct {
	Account           string         `json:"account"`
	ServiceName       string         `json:"service_name"`
	Protocol          string         `json:"protocol,omitempty"`
	Description       string         `json:"description,omitempty"`
	ExternalPort      int32          `json:"external_port"`
	ActiveConnections int64          `json:"active_connections"`
	Health            string         `json:"health"`
	OperatorDrained   bool           `json:"operator_drained"`
	TLS               bool           `json:"tls,omitempty"`
	VPNHostnames      []string       `json:"vpn_hostnames,omitempty"`
	Backends          []BackendStats `json:"backends"`
}

type OverviewResponse struct {
	GeneratedAt       time.Time            `json:"generated_at"`
	Routes            []RouteStatsResponse `json:"routes"`
	ActiveConnections int64                `json:"active_connections"`
	HealthyBackends   int                  `json:"healthy_backends"`
	TotalBackends     int                  `json:"total_backends"`
	P95DialMs         float64              `json:"p95_dial_ms"`
	VPNEnabled        bool                 `json:"vpn_enabled,omitempty"`
	VPNDNSSuffix      string               `json:"vpn_dns_suffix,omitempty"`
}

// DrainScope identifies whether an operator drain applies to a whole route or
// to one backend target.
type DrainScope string

const (
	DrainScopeRoute   DrainScope = "route"
	DrainScopeBackend DrainScope = "backend"
)

// DrainRecord is durable operator intent stored outside the ephemeral data
// plane. Records are keyed by account/service (route) or
// account/service/ip:port (backend) so re-created listeners pick them up.
type DrainRecord struct {
	ID           string     `json:"id"`
	Scope        DrainScope `json:"scope"`
	Account      string     `json:"account"`
	Service      string     `json:"service"`
	ExternalPort int32      `json:"external_port"`
	BackendIP    string     `json:"backend_ip,omitempty"`
	BackendPort  int32      `json:"backend_port,omitempty"`
	Reason       string     `json:"reason,omitempty"`
	Actor        string     `json:"actor,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
}
