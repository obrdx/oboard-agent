package model

const (
	AgentTaskTypeCFMeshManage         = "cf_mesh_manage"
	AgentTaskTypeProbeMeshLink        = "probe_mesh_link"
	AgentCapabilityCFMesh             = "cf_mesh_v1"
	AgentCapabilityCFMeshInstaller    = "cf_mesh_installer_v1"
	AgentCapabilityCFMeshClientManage = "cf_mesh_client_manage_v1"
	AgentCapabilityCFMeshLatency      = "cf_mesh_latency_v1"
	KernelCapabilityMeshOutboundProbe = "mesh_outbound_probe_v1"
)

const (
	CFMeshChannelStable = "stable"
	CFMeshChannelBeta   = "beta"
)

const (
	CFMeshActionEnvCheck             = "env_check"
	CFMeshActionInstall              = "install"
	CFMeshActionUpgradeClient        = "upgrade_client"
	CFMeshActionConfigureMemoryGuard = "configure_memory_guard"
	CFMeshActionRegister             = "register"
	CFMeshActionConnect              = "connect"
	CFMeshActionStatus               = "status"
	CFMeshActionDisconnect           = "disconnect"
	CFMeshActionRemove               = "remove"
	CFMeshActionReconcile            = "reconcile"
)

const (
	CFMeshFailureMissingDependency    = "missing_dependency"
	CFMeshFailureInstallFailed        = "install_failed"
	CFMeshFailureInstallerUnavailable = "installer_unavailable"
	CFMeshFailureAptBusy              = "apt_busy"
	CFMeshFailureAptSignatureFailed   = "apt_signature_failed"
	CFMeshFailureRegisterFailed       = "register_failed"
	CFMeshFailureRouteVerification    = "route_verification_failed"
	CFMeshFailureConflict             = "conflict"
	CFMeshFailureUnsupportedSystem    = "unsupported_system"
	CFMeshFailurePermissionDenied     = "permission_denied"
)

type CFMeshHealthReport struct {
	Managed           bool   `json:"managed"`
	Installed         bool   `json:"installed"`
	Registered        bool   `json:"registered"`
	Connected         bool   `json:"connected"`
	Organization      string `json:"organization,omitempty"`
	DeviceID          string `json:"device_id,omitempty"`
	CFNodeID          string `json:"cf_node_id,omitempty"`
	NetworkID         int64  `json:"network_id,omitempty"`
	MeshIP            string `json:"mesh_ip,omitempty"`
	MeshIPv6          string `json:"mesh_ipv6,omitempty"`
	InterfaceName     string `json:"interface_name,omitempty"`
	ClientVersion     string `json:"client_version,omitempty"`
	ClientChannel     string `json:"client_channel,omitempty"`
	WarpMemoryBytes   int64  `json:"warp_memory_bytes,omitempty"`
	WarpRSSBytes      int64  `json:"warp_rss_bytes,omitempty"`
	WarpSwapBytes     int64  `json:"warp_swap_bytes,omitempty"`
	WarpMemoryLimitMB int    `json:"warp_memory_limit_mb,omitempty"`
	RouteVerified     bool   `json:"route_verified"`
	DNSVerified       bool   `json:"dns_verified"`
	ConflictReason    string `json:"conflict_reason,omitempty"`
	DistroSupported   bool   `json:"distro_supported"`
	UnsupportedReason string `json:"unsupported_reason,omitempty"`
	CheckedAt         string `json:"checked_at,omitempty"`
	Error             string `json:"error,omitempty"`
}

type CFMeshManageTaskPayload struct {
	OperationID       string `json:"operation_id,omitempty"`
	Action            string `json:"action"`
	NetworkID         int64  `json:"network_id,omitempty"`
	Organization      string `json:"organization,omitempty"`
	CFNodeID          string `json:"cf_node_id,omitempty"`
	MeshCIDR          string `json:"mesh_cidr,omitempty"`
	ConnectorToken    string `json:"connector_token,omitempty"`
	AcceptTOS         bool   `json:"accept_tos,omitempty"`
	ConfigGeneration  int64  `json:"config_generation,omitempty"`
	ClientChannel     string `json:"client_channel,omitempty"`
	ApplyMemoryGuard  bool   `json:"apply_memory_guard,omitempty"`
	WarpMemoryLimitMB int    `json:"warp_memory_limit_mb,omitempty"`
	RestartService    bool   `json:"restart_service,omitempty"`
}

type CFMeshManageTaskResult struct {
	OperationID           string   `json:"operation_id,omitempty"`
	Action                string   `json:"action"`
	OK                    bool     `json:"ok"`
	Stage                 string   `json:"stage,omitempty"`
	FailureCode           string   `json:"failure_code,omitempty"`
	Retryable             bool     `json:"retryable"`
	MissingDependencies   []string `json:"missing_dependencies,omitempty"`
	PackageName           string   `json:"package_name,omitempty"`
	InstallerReady        bool     `json:"installer_ready,omitempty"`
	DistroSupported       bool     `json:"distro_supported"`
	UnsupportedReason     string   `json:"unsupported_reason,omitempty"`
	ConflictReason        string   `json:"conflict_reason,omitempty"`
	Installed             bool     `json:"installed"`
	Registered            bool     `json:"registered"`
	Connected             bool     `json:"connected"`
	Organization          string   `json:"organization,omitempty"`
	DeviceID              string   `json:"device_id,omitempty"`
	MeshIP                string   `json:"mesh_ip,omitempty"`
	MeshIPv6              string   `json:"mesh_ipv6,omitempty"`
	InterfaceName         string   `json:"interface_name,omitempty"`
	ClientVersion         string   `json:"client_version,omitempty"`
	ClientChannel         string   `json:"client_channel,omitempty"`
	WarpMemoryBytes       int64    `json:"warp_memory_bytes,omitempty"`
	WarpRSSBytes          int64    `json:"warp_rss_bytes,omitempty"`
	WarpSwapBytes         int64    `json:"warp_swap_bytes,omitempty"`
	WarpMemoryLimitMB     int      `json:"warp_memory_limit_mb,omitempty"`
	RouteVerified         bool     `json:"route_verified"`
	DNSVerified           bool     `json:"dns_verified"`
	DefaultRouteIntact    bool     `json:"default_route_intact"`
	ControllerRouteIntact bool     `json:"controller_route_intact"`
	PublicIPv4RouteIntact bool     `json:"public_ipv4_route_intact"`
	PublicIPv6RouteIntact bool     `json:"public_ipv6_route_intact"`
	ControllerDialOK      bool     `json:"controller_dial_ok"`
	FailClosedRouteActive bool     `json:"fail_closed_route_active"`
	ExistingVPNs          []string `json:"existing_vpns,omitempty"`
	CheckedAt             string   `json:"checked_at,omitempty"`
	Error                 string   `json:"error,omitempty"`
}

type ProbeMeshLinkTaskPayload struct {
	OperationID    string         `json:"operation_id,omitempty"`
	Mode           string         `json:"mode,omitempty"`
	SampleCount    int            `json:"sample_count,omitempty"`
	NetworkID      int64          `json:"network_id,omitempty"`
	SourceServerID int64          `json:"source_server_id,omitempty"`
	TargetServerID int64          `json:"target_server_id,omitempty"`
	StepID         int64          `json:"step_id,omitempty"`
	MeshCIDR       string         `json:"mesh_cidr,omitempty"`
	TargetMeshIP   string         `json:"target_mesh_ip"`
	TargetPort     int            `json:"target_port"`
	Protocol       string         `json:"protocol,omitempty"`
	Outbound       map[string]any `json:"outbound,omitempty"`
}

type ProbeMeshLinkTaskResult struct {
	OperationID      string  `json:"operation_id,omitempty"`
	Mode             string  `json:"mode,omitempty"`
	OK               bool    `json:"ok"`
	TCPReachable     bool    `json:"tcp_reachable"`
	ProtocolVerified bool    `json:"protocol_verified"`
	LatencyMS        int64   `json:"latency_ms,omitempty"`
	MinLatencyMS     int64   `json:"min_latency_ms,omitempty"`
	AvgLatencyMS     int64   `json:"avg_latency_ms,omitempty"`
	MaxLatencyMS     int64   `json:"max_latency_ms,omitempty"`
	JitterMS         int64   `json:"jitter_ms,omitempty"`
	SampleCount      int     `json:"sample_count,omitempty"`
	SuccessCount     int     `json:"success_count,omitempty"`
	LossRate         float64 `json:"loss_rate,omitempty"`
	SamplesMS        []int64 `json:"samples_ms,omitempty"`
	ExitIP           string  `json:"exit_ip,omitempty"`
	TargetMeshIP     string  `json:"target_mesh_ip,omitempty"`
	TargetPort       int     `json:"target_port,omitempty"`
	Protocol         string  `json:"protocol,omitempty"`
	CheckedAt        string  `json:"checked_at,omitempty"`
	Error            string  `json:"error,omitempty"`
}
