package web

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

// SessionSnapshot captures per-session stream, stall, and kernel TCP_INFO state
// for GET /api/paths JSON (never emitted as per-session Prometheus labels).
type SessionSnapshot struct {
	ID                  uint64  `json:"id"`
	ActiveStreams       int     `json:"active_streams"`
	MaxStreams          int     `json:"max_streams,omitempty"`
	Health              string  `json:"health"` // "healthy", "suspect", "cooldown", "degraded"
	ConsecutiveStalls   int     `json:"consecutive_stalls"`
	SuspectStreams      int     `json:"suspect_streams"`
	CooldownRemainingMs int64   `json:"cooldown_remaining_ms"`
	TCPDegraded         bool    `json:"tcp_degraded"`
	HasTCPInfo          bool    `json:"has_tcp_info"`
	Loopback            bool    `json:"loopback,omitempty"`
	Cwnd                uint32  `json:"cwnd,omitempty"`
	RTTMs               float64 `json:"rtt_ms,omitempty"`
	RTOMs               float64 `json:"rto_ms,omitempty"`
	Unacked             uint32  `json:"unacked,omitempty"`
	Retrans             uint32  `json:"retrans,omitempty"`
	TotalRetrans        uint32  `json:"total_retrans,omitempty"`
	Lost                uint32  `json:"lost,omitempty"`
	Backoff             uint8   `json:"backoff,omitempty"`
	Retransmits         uint8   `json:"retransmits,omitempty"`
}

// PathSnapshot captures runtime health, capacity, and latency metrics for one tunnel path.
type PathSnapshot struct {
	Name                   string            `json:"name"`
	Priority               int               `json:"priority"`
	Weight                 int               `json:"weight"`
	RemoteAddr             string            `json:"remote_addr,omitempty"`
	EdgeIP                 string            `json:"edge_ip,omitempty"`
	BindIface              string            `json:"iface,omitempty"`
	State                  string            `json:"state"` // "up", "degraded", "down"
	Up                     bool              `json:"up"`
	ControlUp              bool              `json:"control_up"`
	ActiveSessions         int               `json:"active_sessions"`
	TargetPool             int               `json:"target_pool,omitempty"`
	ActiveStreams          int               `json:"active_streams"`
	MaxStreams             int               `json:"max_streams,omitempty"`
	HasRTT                 bool              `json:"has_rtt"`
	LastRTTMs              float64           `json:"last_rtt_ms"`
	EWMARTTMs              float64           `json:"ewma_rtt_ms"`
	LastHeartbeatAgeMs     int64             `json:"last_heartbeat_age_ms"`
	TotalStreams           uint64            `json:"total_streams"`
	DialErrors             uint64            `json:"dial_errors"`
	OpenErrors             uint64            `json:"open_errors"`
	HeartbeatErrors        uint64            `json:"heartbeat_errors"`
	HealthySessions        int               `json:"healthy_sessions"`
	CooldownSessions       int               `json:"cooldown_sessions"`
	SuspectSessions        int               `json:"suspect_sessions"`
	DegradedSessions       int               `json:"degraded_sessions"`
	StalledStreams         uint64            `json:"stalled_streams"`
	StallEvictions         uint64            `json:"stall_evictions"`
	TCPEvictions           uint64            `json:"tcp_evictions"`
	CircuitState           string            `json:"circuit_state,omitempty"`
	CircuitCooldownMs      int64             `json:"circuit_cooldown_ms,omitempty"`
	CircuitTrips           uint64            `json:"circuit_trips,omitempty"`
	ProbesTotal            uint64            `json:"probes_total,omitempty"`
	ProbesSucceeded        uint64            `json:"probes_succeeded,omitempty"`
	ProbeFailures          uint64            `json:"probe_failures,omitempty"`
	ClientHasHealth        bool              `json:"client_has_health,omitempty"`
	ClientHealthySessions  int               `json:"client_healthy_sessions,omitempty"`
	ClientDegradedSessions int               `json:"client_degraded_sessions,omitempty"`
	ClientTCPEvictions     uint64            `json:"client_tcp_evictions,omitempty"`
	ClientThrottled        bool              `json:"client_throttled,omitempty"`
	HasTCPInfo             bool              `json:"has_tcp_info"`
	TCPLoopbackOnly        bool              `json:"tcp_loopback_only,omitempty"`
	TCPCwndMedian          float64           `json:"tcp_cwnd_median,omitempty"`
	TCPCwndMin             uint32            `json:"tcp_cwnd_min,omitempty"`
	TCPRTTMsMedian         float64           `json:"tcp_rtt_ms_median,omitempty"`
	TCPRTTMsMax            float64           `json:"tcp_rtt_ms_max,omitempty"`
	TCPRTOMsMax            float64           `json:"tcp_rto_ms_max,omitempty"`
	TCPUnackedSum          uint32            `json:"tcp_unacked_sum,omitempty"`
	TCPRetransSum          uint32            `json:"tcp_retrans_sum,omitempty"`
	TCPTotalRetransSum     uint64            `json:"tcp_total_retrans_sum,omitempty"`
	TCPLostSum             uint32            `json:"tcp_lost_sum,omitempty"`
	TCPMaxBackoff          uint8             `json:"tcp_max_backoff,omitempty"`
	Sessions               []SessionSnapshot `json:"sessions,omitempty"`
}

// PathStatusReport is returned by GET /api/paths and rendered by GET /metrics.
type PathStatusReport struct {
	Role               string         `json:"role"` // "server" or "client"
	ActivePriorityTier int            `json:"active_priority_tier"`
	Paths              []PathSnapshot `json:"paths"`
}

// PathStatusProvider supplies a live snapshot of all configured or connected paths.
type PathStatusProvider func() PathStatusReport

// SummarizeSessions sorts p.Sessions deterministically by ID, counts mutually
// exclusive session health buckets, and aggregates WAN TCP_INFO statistics
// across live non-loopback sessions.
func SummarizeSessions(p *PathSnapshot) {
	if p == nil || len(p.Sessions) == 0 {
		return
	}

	sort.Slice(p.Sessions, func(i, j int) bool {
		return p.Sessions[i].ID < p.Sessions[j].ID
	})

	var (
		healthy, cooldown, suspect, degraded int
		cwnds                                []float64
		rtts                                 []float64
		cwndMin                              uint32
		rttMax                               float64
		rtoMax                               float64
		unackedSum                           uint32
		retransSum                           uint32
		totalRetransSum                      uint64
		lostSum                              uint32
		maxBackoff                           uint8
		loopbackSupported                    int
	)

	for _, s := range p.Sessions {
		switch s.Health {
		case "degraded":
			degraded++
		case "cooldown":
			cooldown++
		case "suspect":
			suspect++
		default:
			healthy++
		}

		if !s.HasTCPInfo {
			continue
		}
		if s.Loopback {
			loopbackSupported++
			continue
		}

		if len(cwnds) == 0 || s.Cwnd < cwndMin {
			cwndMin = s.Cwnd
		}
		cwnds = append(cwnds, float64(s.Cwnd))
		rtts = append(rtts, s.RTTMs)
		if s.RTTMs > rttMax {
			rttMax = s.RTTMs
		}
		if s.RTOMs > rtoMax {
			rtoMax = s.RTOMs
		}
		unackedSum += s.Unacked
		retransSum += s.Retrans
		totalRetransSum += uint64(s.TotalRetrans)
		lostSum += s.Lost
		if s.Backoff > maxBackoff {
			maxBackoff = s.Backoff
		}
	}

	p.HealthySessions = healthy
	p.CooldownSessions = cooldown
	p.SuspectSessions = suspect
	p.DegradedSessions = degraded

	if len(cwnds) > 0 {
		p.HasTCPInfo = true
		p.TCPLoopbackOnly = false
		p.TCPCwndMedian = medianFloat64(cwnds)
		p.TCPCwndMin = cwndMin
		p.TCPRTTMsMedian = medianFloat64(rtts)
		p.TCPRTTMsMax = rttMax
		p.TCPRTOMsMax = rtoMax
		p.TCPUnackedSum = unackedSum
		p.TCPRetransSum = retransSum
		p.TCPTotalRetransSum = totalRetransSum
		p.TCPLostSum = lostSum
		p.TCPMaxBackoff = maxBackoff
	} else if loopbackSupported > 0 {
		p.HasTCPInfo = false
		p.TCPLoopbackOnly = true
	} else {
		p.HasTCPInfo = false
		p.TCPLoopbackOnly = false
	}
}

func medianFloat64(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sort.Float64s(vals)
	mid := len(vals) / 2
	if len(vals)%2 == 1 {
		return vals[mid]
	}
	return (vals[mid-1] + vals[mid]) / 2.0
}

func escapePromLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	return v
}

// WritePrometheusMetrics writes report in Prometheus text exposition format (0.0.4).
func WritePrometheusMetrics(w io.Writer, report PathStatusReport) {
	role := report.Role
	if role == "" {
		role = "unknown"
	}
	escapedRole := escapePromLabel(role)

	fmt.Fprintln(w, "# HELP backhaul_active_priority_tier Lowest priority tier currently serving healthy sessions (falls back to degraded tier if none healthy; 0 if all paths are down).")
	fmt.Fprintln(w, "# TYPE backhaul_active_priority_tier gauge")
	fmt.Fprintf(w, "backhaul_active_priority_tier{role=\"%s\"} %d\n", escapedRole, report.ActivePriorityTier)

	fmt.Fprintln(w, "# HELP backhaul_path_up Whether the path has an active control channel and at least one live session (1=up, 0=down).")
	fmt.Fprintln(w, "# TYPE backhaul_path_up gauge")
	for _, p := range report.Paths {
		up := 0
		if p.Up {
			up = 1
		}
		fmt.Fprintf(w, "backhaul_path_up{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, up)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_control_up Whether the path control channel is connected (1=up, 0=down).")
	fmt.Fprintln(w, "# TYPE backhaul_path_control_up gauge")
	for _, p := range report.Paths {
		cu := 0
		if p.ControlUp {
			cu = 1
		}
		fmt.Fprintf(w, "backhaul_path_control_up{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, cu)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_sessions Number of live smux sessions on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_sessions gauge")
	for _, p := range report.Paths {
		fmt.Fprintf(w, "backhaul_path_sessions{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.ActiveSessions)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_healthy_sessions Number of live sessions classified healthy on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_healthy_sessions gauge")
	for _, p := range report.Paths {
		fmt.Fprintf(w, "backhaul_path_healthy_sessions{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.HealthySessions)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_cooldown_sessions Number of live sessions currently on stall cooldown on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_cooldown_sessions gauge")
	for _, p := range report.Paths {
		fmt.Fprintf(w, "backhaul_path_cooldown_sessions{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.CooldownSessions)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_suspect_sessions Number of live sessions currently carrying in-flight suspect streams on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_suspect_sessions gauge")
	for _, p := range report.Paths {
		fmt.Fprintf(w, "backhaul_path_suspect_sessions{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.SuspectSessions)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_degraded_sessions Number of live sessions flagged TCP_INFO-degraded on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_degraded_sessions gauge")
	for _, p := range report.Paths {
		fmt.Fprintf(w, "backhaul_path_degraded_sessions{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.DegradedSessions)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_streams Number of active streams on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_streams gauge")
	for _, p := range report.Paths {
		fmt.Fprintf(w, "backhaul_path_streams{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.ActiveStreams)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_max_streams Configured stream capacity across live sessions on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_max_streams gauge")
	for _, p := range report.Paths {
		if p.MaxStreams <= 0 {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_max_streams{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.MaxStreams)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_rtt_ms EWMA control-channel heartbeat RTT in milliseconds.")
	fmt.Fprintln(w, "# TYPE backhaul_path_rtt_ms gauge")
	for _, p := range report.Paths {
		if !p.HasRTT {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_rtt_ms{role=\"%s\",path=\"%s\",priority=\"%d\"} %.3f\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.EWMARTTMs)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_last_rtt_ms Most recent control-channel heartbeat RTT in milliseconds.")
	fmt.Fprintln(w, "# TYPE backhaul_path_last_rtt_ms gauge")
	for _, p := range report.Paths {
		if !p.HasRTT {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_last_rtt_ms{role=\"%s\",path=\"%s\",priority=\"%d\"} %.3f\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.LastRTTMs)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_last_heartbeat_age_ms Milliseconds elapsed since the last heartbeat on this path (-1 if never seen).")
	fmt.Fprintln(w, "# TYPE backhaul_path_last_heartbeat_age_ms gauge")
	for _, p := range report.Paths {
		fmt.Fprintf(w, "backhaul_path_last_heartbeat_age_ms{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.LastHeartbeatAgeMs)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_streams_total Cumulative streams opened on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_streams_total counter")
	for _, p := range report.Paths {
		fmt.Fprintf(w, "backhaul_path_streams_total{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.TotalStreams)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_stalled_streams_total Cumulative 0-byte stalled streams recorded on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_stalled_streams_total counter")
	for _, p := range report.Paths {
		fmt.Fprintf(w, "backhaul_path_stalled_streams_total{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.StalledStreams)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_evictions_total Cumulative sessions evicted on this path by reason.")
	fmt.Fprintln(w, "# TYPE backhaul_path_evictions_total counter")
	for _, p := range report.Paths {
		name := escapePromLabel(p.Name)
		fmt.Fprintf(w, "backhaul_path_evictions_total{role=\"%s\",path=\"%s\",priority=\"%d\",reason=\"stall\"} %d\n",
			escapedRole, name, p.Priority, p.StallEvictions)
		fmt.Fprintf(w, "backhaul_path_evictions_total{role=\"%s\",path=\"%s\",priority=\"%d\",reason=\"tcp_info\"} %d\n",
			escapedRole, name, p.Priority, p.TCPEvictions)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_circuit_open Whether the path circuit breaker is currently demoted (open or probing: 1=demoted, 0=healthy).")
	fmt.Fprintln(w, "# TYPE backhaul_path_circuit_open gauge")
	for _, p := range report.Paths {
		if p.CircuitState == "" {
			continue
		}
		open := 0
		if p.CircuitState != "healthy" {
			open = 1
		}
		fmt.Fprintf(w, "backhaul_path_circuit_open{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, open)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_circuit_trips_total Cumulative grey-failure circuit trips recorded on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_circuit_trips_total counter")
	for _, p := range report.Paths {
		if p.CircuitState == "" {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_circuit_trips_total{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.CircuitTrips)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_probes_total Cumulative completed synthetic data recovery probes executed on this path by result.")
	fmt.Fprintln(w, "# TYPE backhaul_path_probes_total counter")
	for _, p := range report.Paths {
		if p.CircuitState == "" {
			continue
		}
		name := escapePromLabel(p.Name)
		fmt.Fprintf(w, "backhaul_path_probes_total{role=\"%s\",path=\"%s\",priority=\"%d\",result=\"ok\"} %d\n",
			escapedRole, name, p.Priority, p.ProbesSucceeded)
		fmt.Fprintf(w, "backhaul_path_probes_total{role=\"%s\",path=\"%s\",priority=\"%d\",result=\"failed\"} %d\n",
			escapedRole, name, p.Priority, p.ProbeFailures)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_client_throttled Whether client eviction-storm replenishment throttling is active on this path (1=throttled, 0=normal).")
	fmt.Fprintln(w, "# TYPE backhaul_path_client_throttled gauge")
	for _, p := range report.Paths {
		th := 0
		if p.ClientThrottled {
			th = 1
		}
		fmt.Fprintf(w, "backhaul_path_client_throttled{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, th)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_errors_total Cumulative errors recorded on this path by type.")
	fmt.Fprintln(w, "# TYPE backhaul_path_errors_total counter")
	for _, p := range report.Paths {
		name := escapePromLabel(p.Name)
		fmt.Fprintf(w, "backhaul_path_errors_total{role=\"%s\",path=\"%s\",priority=\"%d\",type=\"dial\"} %d\n",
			escapedRole, name, p.Priority, p.DialErrors)
		fmt.Fprintf(w, "backhaul_path_errors_total{role=\"%s\",path=\"%s\",priority=\"%d\",type=\"open\"} %d\n",
			escapedRole, name, p.Priority, p.OpenErrors)
		fmt.Fprintf(w, "backhaul_path_errors_total{role=\"%s\",path=\"%s\",priority=\"%d\",type=\"heartbeat\"} %d\n",
			escapedRole, name, p.Priority, p.HeartbeatErrors)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_tcp_cwnd_median Median TCP congestion window (packets) across live WAN sessions on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_tcp_cwnd_median gauge")
	for _, p := range report.Paths {
		if !p.HasTCPInfo {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_tcp_cwnd_median{role=\"%s\",path=\"%s\",priority=\"%d\"} %.2f\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.TCPCwndMedian)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_tcp_cwnd_min Minimum TCP congestion window (packets) across live WAN sessions on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_tcp_cwnd_min gauge")
	for _, p := range report.Paths {
		if !p.HasTCPInfo {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_tcp_cwnd_min{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.TCPCwndMin)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_tcp_rtt_ms_median Median kernel TCP smoothed RTT in milliseconds across live WAN sessions on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_tcp_rtt_ms_median gauge")
	for _, p := range report.Paths {
		if !p.HasTCPInfo {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_tcp_rtt_ms_median{role=\"%s\",path=\"%s\",priority=\"%d\"} %.3f\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.TCPRTTMsMedian)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_tcp_rtt_ms_max Maximum kernel TCP smoothed RTT in milliseconds across live WAN sessions on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_tcp_rtt_ms_max gauge")
	for _, p := range report.Paths {
		if !p.HasTCPInfo {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_tcp_rtt_ms_max{role=\"%s\",path=\"%s\",priority=\"%d\"} %.3f\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.TCPRTTMsMax)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_tcp_rto_ms_max Maximum kernel TCP retransmission timeout in milliseconds across live WAN sessions on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_tcp_rto_ms_max gauge")
	for _, p := range report.Paths {
		if !p.HasTCPInfo {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_tcp_rto_ms_max{role=\"%s\",path=\"%s\",priority=\"%d\"} %.3f\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.TCPRTOMsMax)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_tcp_unacked Sum of currently unacknowledged packets across live WAN sessions on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_tcp_unacked gauge")
	for _, p := range report.Paths {
		if !p.HasTCPInfo {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_tcp_unacked{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.TCPUnackedSum)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_tcp_retrans Sum of currently retransmitting packets across live WAN sessions on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_tcp_retrans gauge")
	for _, p := range report.Paths {
		if !p.HasTCPInfo {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_tcp_retrans{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.TCPRetransSum)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_tcp_total_retrans Sum of cumulative kernel retransmits across currently live WAN sessions on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_tcp_total_retrans gauge")
	for _, p := range report.Paths {
		if !p.HasTCPInfo {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_tcp_total_retrans{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.TCPTotalRetransSum)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_tcp_lost Sum of packets marked lost across live WAN sessions on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_tcp_lost gauge")
	for _, p := range report.Paths {
		if !p.HasTCPInfo {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_tcp_lost{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.TCPLostSum)
	}

	fmt.Fprintln(w, "# HELP backhaul_path_tcp_backoff_max Maximum exponential RTO backoff count across live WAN sessions on this path.")
	fmt.Fprintln(w, "# TYPE backhaul_path_tcp_backoff_max gauge")
	for _, p := range report.Paths {
		if !p.HasTCPInfo {
			continue
		}
		fmt.Fprintf(w, "backhaul_path_tcp_backoff_max{role=\"%s\",path=\"%s\",priority=\"%d\"} %d\n",
			escapedRole, escapePromLabel(p.Name), p.Priority, p.TCPMaxBackoff)
	}
}
