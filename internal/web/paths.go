package web

import (
	"fmt"
	"io"
	"strings"
)

// PathSnapshot captures runtime health, capacity, and latency metrics for one tunnel path.
type PathSnapshot struct {
	Name               string  `json:"name"`
	Priority           int     `json:"priority"`
	Weight             int     `json:"weight"`
	RemoteAddr         string  `json:"remote_addr,omitempty"`
	EdgeIP             string  `json:"edge_ip,omitempty"`
	BindIface          string  `json:"iface,omitempty"`
	State              string  `json:"state"` // "up", "degraded", "down"
	Up                 bool    `json:"up"`
	ControlUp          bool    `json:"control_up"`
	ActiveSessions     int     `json:"active_sessions"`
	TargetPool         int     `json:"target_pool,omitempty"`
	ActiveStreams      int     `json:"active_streams"`
	MaxStreams         int     `json:"max_streams,omitempty"`
	HasRTT             bool    `json:"has_rtt"`
	LastRTTMs          float64 `json:"last_rtt_ms"`
	EWMARTTMs          float64 `json:"ewma_rtt_ms"`
	LastHeartbeatAgeMs int64   `json:"last_heartbeat_age_ms"`
	TotalStreams       uint64  `json:"total_streams"`
	DialErrors         uint64  `json:"dial_errors"`
	OpenErrors         uint64  `json:"open_errors"`
	HeartbeatErrors    uint64  `json:"heartbeat_errors"`
}

// PathStatusReport is returned by GET /api/paths and rendered by GET /metrics.
type PathStatusReport struct {
	Role               string         `json:"role"` // "server" or "client"
	ActivePriorityTier int            `json:"active_priority_tier"`
	Paths              []PathSnapshot `json:"paths"`
}

// PathStatusProvider supplies a live snapshot of all configured or connected paths.
type PathStatusProvider func() PathStatusReport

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

	fmt.Fprintln(w, "# HELP backhaul_active_priority_tier Lowest priority tier currently serving healthy sessions (0 if all paths are down).")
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
}
