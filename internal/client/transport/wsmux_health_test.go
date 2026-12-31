package transport

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/musix/backhaul/config"
	"github.com/musix/backhaul/internal/utils/network"
	"github.com/sirupsen/logrus"
	"github.com/xtaci/smux"
)

func quietClientLogger() *logrus.Logger {
	l := logrus.New()
	l.SetOutput(io.Discard)
	l.SetLevel(logrus.ErrorLevel)
	return l
}

func newTestClientSmux(t *testing.T) (*smux.Session, net.Conn, func()) {
	t.Helper()
	c1, c2 := net.Pipe()
	cfg := smux.DefaultConfig()
	cfg.KeepAliveDisabled = true

	srvSess, err := smux.Server(c1, cfg)
	if err != nil {
		_ = c1.Close()
		_ = c2.Close()
		t.Fatalf("smux.Server: %v", err)
	}
	cliSess, err := smux.Client(c2, cfg)
	if err != nil {
		_ = srvSess.Close()
		_ = c1.Close()
		_ = c2.Close()
		t.Fatalf("smux.Client: %v", err)
	}
	return srvSess, c1, func() {
		_ = srvSess.Close()
		_ = cliSess.Close()
		_ = c1.Close()
		_ = c2.Close()
	}
}

func TestClientProbeSessionsHealthAndPathStatus(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client := NewWSMuxClient(ctx, &WsMuxConfig{
		Token: "test-token",
		Mode:  config.WSSMUX,
		Paths: []config.ClientPathConfig{
			{
				Name:           "wan-1",
				RemoteAddr:     "example.com:443",
				Priority:       1,
				Weight:         1,
				ConnectionPool: 3,
				MaxPool:        6,
			},
		},
	}, quietClientLogger())

	var (
		mu       sync.Mutex
		probeMap = make(map[net.Conn]network.TCPHealthInfo)
	)
	client.tcpProbe = func(c net.Conn) network.TCPHealthInfo {
		mu.Lock()
		defer mu.Unlock()
		return probeMap[c]
	}

	w := client.workers[0]
	w.controlUp.Store(true)

	s0, r0, c0 := newTestClientSmux(t)
	defer c0()
	s1, r1, c1 := newTestClientSmux(t)
	defer c1()
	s2, r2, c2 := newTestClientSmux(t)
	defer c2()

	e0 := &clientSessionEntry{id: client.nextSessionID.Add(1), session: s0, rawConn: r0}
	e1 := &clientSessionEntry{id: client.nextSessionID.Add(1), session: s1, rawConn: r1}
	e2 := &clientSessionEntry{id: client.nextSessionID.Add(1), session: s2, rawConn: r2}
	e2.activeStreams.Store(3)

	w.sessMu.Lock()
	w.sessions[s0] = e0
	w.sessions[s1] = e1
	w.sessions[s2] = e2
	w.sessMu.Unlock()
	w.activeSessions.Store(3)

	healthyInfo := network.TCPHealthInfo{
		Supported: true, Established: true,
		RTO: 240 * time.Millisecond, RTT: 40 * time.Millisecond,
		SndCwnd: 20, Unacked: 1, Retrans: 0, TotalRetrans: 2,
	}
	degradedInfo := network.TCPHealthInfo{
		Supported: true, Established: true,
		RTO: 3400 * time.Millisecond, RTT: 1200 * time.Millisecond,
		SndCwnd: 2, Unacked: 2, Retrans: 1, TotalRetrans: 15, Lost: 1, Backoff: 1,
	}
	severeInfo := network.TCPHealthInfo{
		Supported: true, Established: true,
		RTO: 6000 * time.Millisecond, RTT: 1600 * time.Millisecond,
		SndCwnd: 1, Unacked: 3, Retrans: 2, TotalRetrans: 30, Lost: 2, Backoff: 3,
	}

	mu.Lock()
	probeMap[r0] = severeInfo
	probeMap[r1] = degradedInfo
	probeMap[r2] = healthyInfo
	mu.Unlock()

	// Tick 1: severe e0 evicted immediately; degraded e1 flagged (1/3); healthy e2 untouched.
	ev1 := client.probeSessionsHealth()
	if len(ev1) != 1 || ev1[0].sessionID != e0.id || !e0.closed.Load() {
		t.Fatalf("expected tick 1 to evict only severe e0, got %+v", ev1)
	}
	if !e1.tcpDegraded.Load() || e1.closed.Load() {
		t.Fatalf("expected e1 to be marked degraded but remain open on tick 1")
	}
	if got := w.tcpEvictions.Load(); got != 1 {
		t.Fatalf("expected tcpEvictions=1, got %d", got)
	}

	// Verify PathStatus reports sorted sessions, health counts, and WAN TCP_INFO aggregates
	// over remaining live sessions e1 (degraded, cwnd=2, rtt=1200ms) and e2 (healthy, cwnd=20, rtt=40ms).
	rep := client.PathStatus()
	if rep.Role != "client" || len(rep.Paths) != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	p := rep.Paths[0]
	if p.ActiveSessions != 2 || p.HealthySessions != 1 || p.DegradedSessions != 1 || p.TCPEvictions != 1 {
		t.Fatalf("unexpected session/eviction counts: %+v", p)
	}
	if !p.HasTCPInfo || p.TCPLoopbackOnly {
		t.Fatalf("expected HasTCPInfo=true and TCPLoopbackOnly=false, got %+v", p)
	}
	if p.TCPCwndMedian != 11 || p.TCPCwndMin != 2 || p.TCPRTTMsMedian != 620 || p.TCPRTTMsMax != 1200 || p.TCPRTOMsMax != 3400 {
		t.Fatalf("unexpected TCP_INFO aggregates: %+v", p)
	}
	if p.TCPUnackedSum != 3 || p.TCPRetransSum != 1 || p.TCPTotalRetransSum != 17 || p.TCPLostSum != 1 || p.TCPMaxBackoff != 1 {
		t.Fatalf("unexpected TCP_INFO sums/max: %+v", p)
	}
	if len(p.Sessions) != 2 || p.Sessions[0].ID != e1.id || p.Sessions[1].ID != e2.id {
		t.Fatalf("expected sessions sorted by ID [%d, %d], got %+v", e1.id, e2.id, p.Sessions)
	}
	if p.Sessions[0].Health != "degraded" || p.Sessions[1].Health != "healthy" || p.Sessions[1].ActiveStreams != 3 {
		t.Fatalf("unexpected per-session health/streams: %+v", p.Sessions)
	}

	// Tick 2: degraded e1 still alive (2/3).
	if ev2 := client.probeSessionsHealth(); len(ev2) != 0 {
		t.Fatalf("expected no eviction on tick 2, got %+v", ev2)
	}

	// Tick 3: degraded e1 evicted because healthy sibling e2 exists.
	ev3 := client.probeSessionsHealth()
	if len(ev3) != 1 || ev3[0].sessionID != e1.id || !e1.closed.Load() {
		t.Fatalf("expected tick 3 to evict persistent degraded e1, got %+v", ev3)
	}
	if got := w.tcpEvictions.Load(); got != 2 {
		t.Fatalf("expected tcpEvictions=2, got %d", got)
	}

	// When the last remaining session e2 becomes degraded (0 healthy siblings),
	// client must NOT wipe out the pool across consecutive probe ticks.
	mu.Lock()
	probeMap[r2] = degradedInfo
	mu.Unlock()
	for i := 0; i < 5; i++ {
		if ev := client.probeSessionsHealth(); len(ev) != 0 {
			t.Fatalf("expected pool to be spared when no healthy sibling exists, got %+v", ev)
		}
	}
	if e2.closed.Load() || !e2.tcpDegraded.Load() {
		t.Fatalf("expected e2 to stay live and degraded when sole session")
	}

	// Loopback-only sessions set TCPLoopbackOnly=true and omit WAN HasTCPInfo.
	mu.Lock()
	probeMap[r2] = network.TCPHealthInfo{
		Supported: true, Established: true, Loopback: true,
		RTO: 200 * time.Millisecond, RTT: 50 * time.Microsecond, SndCwnd: 10,
	}
	mu.Unlock()
	client.probeSessionsHealth()
	repLoop := client.PathStatus()
	pLoop := repLoop.Paths[0]
	if pLoop.HasTCPInfo || !pLoop.TCPLoopbackOnly {
		t.Fatalf("expected HasTCPInfo=false and TCPLoopbackOnly=true on loopback-only path, got %+v", pLoop)
	}
	if pLoop.HealthySessions != 1 || pLoop.DegradedSessions != 0 {
		t.Fatalf("expected loopback recovery to clear degraded flag, got %+v", pLoop)
	}

	// An unsupported/failed probe on a sibling session must NOT count as a healthy sibling
	// and must NOT cause eviction of a degraded session.
	s3, r3, c3 := newTestClientSmux(t)
	defer c3()
	e3 := &clientSessionEntry{id: client.nextSessionID.Add(1), session: s3, rawConn: r3}
	w.sessMu.Lock()
	w.sessions[s3] = e3
	w.sessMu.Unlock()

	mu.Lock()
	probeMap[r2] = degradedInfo
	probeMap[r3] = network.TCPHealthInfo{Supported: false}
	mu.Unlock()
	for i := 0; i < 4; i++ {
		if ev := client.probeSessionsHealth(); len(ev) != 0 {
			t.Fatalf("tick %d: unsupported sibling probe must not count as healthy sibling, got eviction %+v", i+1, ev)
		}
	}
	if e2.closed.Load() {
		t.Fatalf("e2 should not have been evicted with only an unsupported-probe sibling")
	}
}
