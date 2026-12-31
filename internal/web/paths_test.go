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
		return PathStatusReport{
			Role:               "server",
			ActivePriorityTier: 1,
			Paths: []PathSnapshot{
				{
					Name:               `mlv-"ip1"\test`,
					Priority:           1,
					Weight:             1,
					State:              "up",
					Up:                 true,
					ControlUp:          true,
					ActiveSessions:     4,
					ActiveStreams:      12,
					MaxStreams:         64,
					HasRTT:             true,
					LastRTTMs:          42.5,
					EWMARTTMs:          40.25,
					LastHeartbeatAgeMs: 120,
					TotalStreams:       99,
					DialErrors:         0,
					OpenErrors:         1,
					HeartbeatErrors:    2,
				},
				{
					Name:               "mlv-ip2",
					Priority:           2,
					Weight:             1,
					State:              "up",
					Up:                 true,
					ControlUp:          true,
					ActiveSessions:     1,
					ActiveStreams:      0,
					MaxStreams:         16,
					HasRTT:             true,
					LastRTTMs:          55.0,
					EWMARTTMs:          55.0,
					LastHeartbeatAgeMs: 200,
					TotalStreams:       0,
				},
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
	if got.Paths[0].EWMARTTMs != 40.25 || got.Paths[1].Priority != 2 {
		t.Fatalf("unexpected path snapshots: %+v", got.Paths)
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
		`backhaul_path_rtt_ms{role="server",path="mlv-ip2",priority="2"} 55.000`,
		`backhaul_path_errors_total{role="server",path="mlv-\"ip1\"\\test",priority="1",type="open"} 1`,
		`backhaul_path_errors_total{role="server",path="mlv-\"ip1\"\\test",priority="1",type="heartbeat"} 2`,
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q\nfull output:\n%s", want, body)
		}
	}
	// Unmeasured paths must not emit fake 0.000 RTT or 0 max_streams gauges.
	for _, unwanted := range []string{
		`backhaul_path_rtt_ms{role="server",path="unmeasured"`,
		`backhaul_path_last_rtt_ms{role="server",path="unmeasured"`,
		`backhaul_path_max_streams{role="server",path="unmeasured"`,
	} {
		if strings.Contains(body, unwanted) {
			t.Errorf("metrics output should not contain %q\nfull output:\n%s", unwanted, body)
		}
	}
}
