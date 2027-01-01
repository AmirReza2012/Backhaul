package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestAPIPathsAndPrometheusMetrics(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logger := logrus.New()
	status := "Connected"
	u := NewDataStore("", ctx, "", false, &status, logger)

	u.SetPathStatusProvider(func() PathStatusReport {
		wan := PathSnapshot{
			Name:                   `mlv-"ip1"\test`,
			Priority:               1,
			Weight:                 1,
			State:                  "up",
			Up:                     true,
			ControlUp:              true,
			ActiveSessions:         4,
			TargetPool:             4,
			ActiveStreams:          12,
			MaxStreams:             64,
			HasRTT:                 true,
			LastRTTMs:              42.5,
			EWMARTTMs:              40.25,
			LastHeartbeatAgeMs:     120,
			TotalStreams:           99,
			DialErrors:             0,
			OpenErrors:             1,
			HeartbeatErrors:        2,
			StalledStreams:         5,
			StallEvictions:         2,
			TCPEvictions:           3,
			CircuitState:           "open",
			CircuitCooldownMs:      12500,
			CircuitTrips:           2,
			ProbesTotal:            3,
			ProbesSucceeded:        1,
			ProbeFailures:          2,
			ClientHasHealth:        true,
			ClientHealthySessions:  0,
			ClientDegradedSessions: 4,
			ClientTCPEvictions:     1461,
			ClientThrottled:        true,
			Sessions: []SessionSnapshot{
				{ID: 4, ActiveStreams: 0, MaxStreams: 16, Health: "degraded", TCPDegraded: true, HasTCPInfo: true, Cwnd: 2, RTTMs: 1200, RTOMs: 4200, Unacked: 3, Retrans: 2, TotalRetrans: 18, Lost: 1, Backoff: 2, Retransmits: 2},
				{ID: 1, ActiveStreams: 6, MaxStreams: 16, Health: "healthy", HasTCPInfo: true, Cwnd: 20, RTTMs: 40, RTOMs: 240, TotalRetrans: 1},
				{ID: 2, ActiveStreams: 4, MaxStreams: 16, Health: "suspect", SuspectStreams: 1, HasTCPInfo: true, Cwnd: 10, RTTMs: 80, RTOMs: 400, Unacked: 1, TotalRetrans: 2},
				{ID: 3, ActiveStreams: 2, MaxStreams: 16, Health: "cooldown", ConsecutiveStalls: 1, CooldownRemainingMs: 3200, HasTCPInfo: true, Cwnd: 8, RTTMs: 100, RTOMs: 600, Retrans: 1, TotalRetrans: 4},
			},
		}
		SummarizeSessions(&wan)

		loopback := PathSnapshot{
			Name:               "mlv-ip2",
			Priority:           2,
			Weight:             1,
			State:              "up",
			Up:                 true,
			ControlUp:          true,
			ActiveSessions:     1,
			TargetPool:         1,
			ActiveStreams:      0,
			MaxStreams:         16,
			HasRTT:             true,
			LastRTTMs:          55.0,
			EWMARTTMs:          55.0,
			LastHeartbeatAgeMs: 200,
			TotalStreams:       0,
			Sessions: []SessionSnapshot{
				{ID: 10, ActiveStreams: 0, MaxStreams: 16, Health: "healthy", HasTCPInfo: true, Loopback: true, Cwnd: 10, RTTMs: 0.05, RTOMs: 200},
			},
		}
		SummarizeSessions(&loopback)

		return PathStatusReport{
			Role:               "server",
			ActivePriorityTier: 1,
			Paths: []PathSnapshot{
				wan,
				loopback,
				{
					Name:               "unmeasured",
					Priority:           3,
					Weight:             1,
					State:              "degraded",
					Up:                 false,
					ControlUp:          true,
					HasRTT:             false,
					LastHeartbeatAgeMs: -1,
				},
			},
		}
	})

	handler := u.Handler()

	// Verify / renders index.html cleanly through html/template and /data returns 404 when sniffer is disabled.
	idxReq := httptest.NewRequest(http.MethodGet, "/", nil)
	idxRec := httptest.NewRecorder()
	handler.ServeHTTP(idxRec, idxReq)
	if idxRec.Code != http.StatusOK || !strings.Contains(idxRec.Body.String(), "Tunnel Paths") {
		t.Fatalf("GET / failed: status=%d", idxRec.Code)
	}

	dataReq := httptest.NewRequest(http.MethodGet, "/data", nil)
	dataRec := httptest.NewRecorder()
	handler.ServeHTTP(dataRec, dataReq)
	if dataRec.Code != http.StatusNotFound {
		t.Fatalf("GET /data when sniffer=false status = %d, want 404", dataRec.Code)
	}

	// Verify /api/paths JSON
	req := httptest.NewRequest(http.MethodGet, "/api/paths", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/paths status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("GET /api/paths Content-Type = %q", ct)
	}

	var got PathStatusReport
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal /api/paths: %v", err)
	}
	if got.Role != "server" || got.ActivePriorityTier != 1 || len(got.Paths) != 3 {
		t.Fatalf("unexpected report: %+v", got)
	}
	wanGot := got.Paths[0]
	if wanGot.EWMARTTMs != 40.25 || !wanGot.HasTCPInfo || wanGot.TCPLoopbackOnly {
		t.Fatalf("unexpected WAN path snapshot: %+v", wanGot)
	}
	if wanGot.HealthySessions != 1 || wanGot.SuspectSessions != 1 || wanGot.CooldownSessions != 1 || wanGot.DegradedSessions != 1 {
		t.Fatalf("unexpected WAN health counts: %+v", wanGot)
	}
	if wanGot.StalledStreams != 5 || wanGot.StallEvictions != 2 || wanGot.TCPEvictions != 3 {
		t.Fatalf("unexpected WAN stall/eviction counters: %+v", wanGot)
	}
	if wanGot.TCPCwndMedian != 9 || wanGot.TCPCwndMin != 2 || wanGot.TCPRTTMsMedian != 90 || wanGot.TCPRTTMsMax != 1200 || wanGot.TCPRTOMsMax != 4200 {
		t.Fatalf("unexpected WAN TCP_INFO aggregates: %+v", wanGot)
	}
	if wanGot.TCPUnackedSum != 4 || wanGot.TCPRetransSum != 3 || wanGot.TCPTotalRetransSum != 25 || wanGot.TCPLostSum != 1 || wanGot.TCPMaxBackoff != 2 {
		t.Fatalf("unexpected WAN TCP_INFO sums: %+v", wanGot)
	}
	if len(wanGot.Sessions) != 4 || wanGot.Sessions[0].ID != 1 || wanGot.Sessions[3].ID != 4 {
		t.Fatalf("expected Sessions sorted by ID ascending, got %+v", wanGot.Sessions)
	}

	lbGot := got.Paths[1]
	if lbGot.Priority != 2 || lbGot.HasTCPInfo || !lbGot.TCPLoopbackOnly || lbGot.HealthySessions != 1 {
		t.Fatalf("unexpected loopback-only path snapshot: %+v", lbGot)
	}

	// Verify /metrics Prometheus exposition format
	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mRec := httptest.NewRecorder()
	handler.ServeHTTP(mRec, mReq)

	if mRec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", mRec.Code)
	}
	body := mRec.Body.String()
	wantSubstrings := []string{
		`backhaul_active_priority_tier{role="server"} 1`,
		`backhaul_path_up{role="server",path="mlv-\"ip1\"\\test",priority="1"} 1`,
		`backhaul_path_sessions{role="server",path="mlv-ip2",priority="2"} 1`,
		`backhaul_path_healthy_sessions{role="server",path="mlv-\"ip1\"\\test",priority="1"} 1`,
		`backhaul_path_cooldown_sessions{role="server",path="mlv-\"ip1\"\\test",priority="1"} 1`,
		`backhaul_path_suspect_sessions{role="server",path="mlv-\"ip1\"\\test",priority="1"} 1`,
		`backhaul_path_degraded_sessions{role="server",path="mlv-\"ip1\"\\test",priority="1"} 1`,
		`backhaul_path_rtt_ms{role="server",path="mlv-ip2",priority="2"} 55.000`,
		`backhaul_path_stalled_streams_total{role="server",path="mlv-\"ip1\"\\test",priority="1"} 5`,
		`backhaul_path_evictions_total{role="server",path="mlv-\"ip1\"\\test",priority="1",reason="stall"} 2`,
		`backhaul_path_evictions_total{role="server",path="mlv-\"ip1\"\\test",priority="1",reason="tcp_info"} 3`,
		`backhaul_path_circuit_open{role="server",path="mlv-\"ip1\"\\test",priority="1"} 1`,
		`backhaul_path_circuit_trips_total{role="server",path="mlv-\"ip1\"\\test",priority="1"} 2`,
		`backhaul_path_probes_total{role="server",path="mlv-\"ip1\"\\test",priority="1",result="ok"} 1`,
		`backhaul_path_probes_total{role="server",path="mlv-\"ip1\"\\test",priority="1",result="failed"} 2`,
		`backhaul_path_client_throttled{role="server",path="mlv-\"ip1\"\\test",priority="1"} 1`,
		`backhaul_path_errors_total{role="server",path="mlv-\"ip1\"\\test",priority="1",type="open"} 1`,
		`backhaul_path_errors_total{role="server",path="mlv-\"ip1\"\\test",priority="1",type="heartbeat"} 2`,
		`# TYPE backhaul_path_tcp_total_retrans gauge`,
		`backhaul_path_tcp_cwnd_median{role="server",path="mlv-\"ip1\"\\test",priority="1"} 9.00`,
		`backhaul_path_tcp_cwnd_min{role="server",path="mlv-\"ip1\"\\test",priority="1"} 2`,
		`backhaul_path_tcp_rtt_ms_median{role="server",path="mlv-\"ip1\"\\test",priority="1"} 90.000`,
		`backhaul_path_tcp_rtt_ms_max{role="server",path="mlv-\"ip1\"\\test",priority="1"} 1200.000`,
		`backhaul_path_tcp_rto_ms_max{role="server",path="mlv-\"ip1\"\\test",priority="1"} 4200.000`,
		`backhaul_path_tcp_unacked{role="server",path="mlv-\"ip1\"\\test",priority="1"} 4`,
		`backhaul_path_tcp_retrans{role="server",path="mlv-\"ip1\"\\test",priority="1"} 3`,
		`backhaul_path_tcp_total_retrans{role="server",path="mlv-\"ip1\"\\test",priority="1"} 25`,
		`backhaul_path_tcp_lost{role="server",path="mlv-\"ip1\"\\test",priority="1"} 1`,
		`backhaul_path_tcp_backoff_max{role="server",path="mlv-\"ip1\"\\test",priority="1"} 2`,
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q\nfull output:\n%s", want, body)
		}
	}

	// Unmeasured and loopback-only paths must NOT emit misleading TCP_INFO or 0 RTT/max_streams gauges.
	for _, unwanted := range []string{
		`backhaul_path_rtt_ms{role="server",path="unmeasured"`,
		`backhaul_path_last_rtt_ms{role="server",path="unmeasured"`,
		`backhaul_path_max_streams{role="server",path="unmeasured"`,
		`backhaul_path_tcp_cwnd_median{role="server",path="mlv-ip2"`,
		`backhaul_path_tcp_cwnd_min{role="server",path="mlv-ip2"`,
		`backhaul_path_tcp_rtt_ms_median{role="server",path="mlv-ip2"`,
		`backhaul_path_tcp_rto_ms_max{role="server",path="mlv-ip2"`,
		`backhaul_path_tcp_total_retrans{role="server",path="mlv-ip2"`,
		`backhaul_path_tcp_cwnd_median{role="server",path="unmeasured"`,
		`backhaul_path_tcp_backoff_max{role="server",path="unmeasured"`,
	} {
		if strings.Contains(body, unwanted) {
			t.Errorf("metrics output should not contain %q\nfull output:\n%s", unwanted, body)
		}
	}
}
