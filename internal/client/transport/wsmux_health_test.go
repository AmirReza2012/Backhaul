package transport

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/musix/backhaul/config"
	"github.com/musix/backhaul/internal/utils"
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

func TestClientEvictionThrottleAndControlSignaling(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	now := time.Unix(1_700_000_000, 0)
	client := NewWSMuxClient(ctx, &WsMuxConfig{
		Token:            "test-token",
		Mode:             config.WSSMUX,
		EvictWindow:      30 * time.Second,
		EvictBackoffBase: 2 * time.Second,
		EvictBackoffMax:  16 * time.Second,
		Paths: []config.ClientPathConfig{
			{
				Name:           "mlv-ip1",
				RemoteAddr:     "example.com:443",
				Priority:       1,
				Weight:         1,
				ConnectionPool: 8,
				MaxPool:        32,
			},
		},
	}, quietClientLogger())
	client.nowFn = func() time.Time { return now }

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
	ctrlOut := make(chan []byte, 16)
	w.setControlWriteChan(ctrlOut)

	s0, r0, c0 := newTestClientSmux(t)
	defer c0()
	s1, r1, c1 := newTestClientSmux(t)
	defer c1()
	e0 := &clientSessionEntry{id: 501, session: s0, rawConn: r0}
	e1 := &clientSessionEntry{id: 502, session: s1, rawConn: r1}

	w.sessMu.Lock()
	w.sessions[s0] = e0
	w.sessions[s1] = e1
	w.sessMu.Unlock()
	w.activeSessions.Store(2)

	severeInfo := network.TCPHealthInfo{
		Supported: true, Established: true,
		RTO: 6000 * time.Millisecond, RTT: 1600 * time.Millisecond,
		SndCwnd: 1, Unacked: 3, Retrans: 2, TotalRetrans: 30, Lost: 2, Backoff: 3,
	}
	mu.Lock()
	probeMap[r0] = severeInfo
	probeMap[r1] = severeInfo
	mu.Unlock()

	// Evicting all severe sessions triggers throttle (effective pool drops to 1, backoff=2s)
	// and emits SG_SessionEvict + SG_PathHealth frames on the control write channel.
	ev := client.probeSessionsHealth()
	if len(ev) != 2 {
		t.Fatalf("expected 2 severe evictions, got %d", len(ev))
	}
	if !w.evictThrottle.isThrottled() {
		t.Fatalf("expected worker to enter eviction throttle")
	}
	if gotPool := w.effectiveBasePool(); gotPool != 1 {
		t.Fatalf("effectiveBasePool while throttled = %d, want 1", gotPool)
	}
	if w.canDialSession() {
		t.Fatalf("expected canDialSession=false immediately after eviction storm")
	}

	// Handshake backoff reset MUST NOT clear eviction throttle!
	w.resetSessionDialBackoff()
	if !w.evictThrottle.isThrottled() || w.canDialSession() {
		t.Fatalf("resetSessionDialBackoff must not clear eviction throttle")
	}

	// Verify emitted control frames contain SG_SessionEvict (with IDs 501, 502) and SG_PathHealth.
	var gotEvictIDs []uint64
	var gotHealth *utils.PathHealthSignal
	for len(ctrlOut) > 0 {
		frame := <-ctrlOut
		switch frame[0] {
		case utils.SG_SessionEvict:
			reason, _, ids, ok := utils.DecodeSessionEvict(frame)
			if !ok || reason != utils.EvictReasonTCPSevere {
				t.Fatalf("unexpected SG_SessionEvict frame: reason=%d ok=%v", reason, ok)
			}
			gotEvictIDs = append(gotEvictIDs, ids...)
		case utils.SG_PathHealth:
			h, ok := utils.DecodePathHealth(frame)
			if !ok {
				t.Fatalf("failed to decode SG_PathHealth")
			}
			gotHealth = &h
		}
	}
	if len(gotEvictIDs) != 2 {
		t.Fatalf("expected 2 evicted session IDs emitted on /channel, got %v", gotEvictIDs)
	}
	if gotHealth == nil || !gotHealth.HasWANInfo || !gotHealth.Throttled || gotHealth.HealthySessions != 0 || gotHealth.RecentEvictions != 2 {
		t.Fatalf("unexpected SG_PathHealth payload: %+v", gotHealth)
	}

	// After 2s backoff elapses, worker is allowed to dial 1 probe session.
	now = now.Add(2 * time.Second)
	if !w.canDialSession() {
		t.Fatalf("expected canDialSession=true after 2s eviction backoff elapsed")
	}

	// An idle probe socket sitting healthy for >30s with 0 new streams MUST NOT
	// prematurely exit throttle (idle sockets always look healthy during grey failure).
	s2, r2, c2 := newTestClientSmux(t)
	defer c2()
	e2 := &clientSessionEntry{id: 503, session: s2, rawConn: r2}
	w.sessMu.Lock()
	w.sessions[s2] = e2
	w.sessMu.Unlock()
	mu.Lock()
	probeMap[r2] = network.TCPHealthInfo{
		Supported: true, Established: true, RTO: 200 * time.Millisecond, RTT: 40 * time.Millisecond, SndCwnd: 10,
	}
	mu.Unlock()
	now = now.Add(60 * time.Second)
	client.probeSessionsHealth()
	if !w.evictThrottle.isThrottled() || w.effectiveBasePool() != 1 {
		t.Fatalf("idle probe socket must not exit eviction throttle without synthetic probe or active traffic")
	}

	// Healthy synthetic probe immediately clears eviction throttle and restores full base pool (8).
	w.onProbeHealthy()
	if w.evictThrottle.isThrottled() || w.effectiveBasePool() != 8 {
		t.Fatalf("expected onProbeHealthy to clear throttle and restore pool=8, got throttled=%v pool=%d",
			w.evictThrottle.isThrottled(), w.effectiveBasePool())
	}
}

func TestClientHealthReportRetryOnFullChannelAndProbeRetransDelta(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	now := time.Unix(1_700_000_000, 0)
	client := NewWSMuxClient(ctx, &WsMuxConfig{
		Token: "test-token",
		Mode:  config.WSSMUX,
		Paths: []config.ClientPathConfig{
			{
				Name:           "wan-1",
				RemoteAddr:     "example.com:443",
				Priority:       1,
				Weight:         1,
				ConnectionPool: 4,
				MaxPool:        8,
			},
		},
	}, quietClientLogger())
	client.nowFn = func() time.Time { return now }
	w := client.workers[0]

	// 1. Dropped SG_PathHealth on a full control write channel must NOT be cached as sent.
	fullCh := make(chan []byte, 1)
	fullCh <- []byte{utils.SG_HB}
	w.setControlWriteChan(fullCh)

	sig := utils.PathHealthSignal{ActiveSessions: 1, HealthySessions: 0, DegradedSessions: 1, HasWANInfo: true}
	if sent := w.maybeReportPathHealth(now, sig, true); sent {
		t.Fatalf("expected maybeReportPathHealth to return false when control channel is full")
	}
	<-fullCh // Drain channel; retrying with the same non-forced signal must now succeed!
	if sent := w.maybeReportPathHealth(now, sig, false); !sent {
		t.Fatalf("expected unsent SG_PathHealth to retry and succeed once channel has space")
	}

	// 2. handleProbeStream must detect heavy TotalRetrans delta during the probe even when post-ACK Unacked==0.
	var (
		mu         sync.Mutex
		probeCalls int
	)
	client.tcpProbe = func(net.Conn) network.TCPHealthInfo {
		mu.Lock()
		defer mu.Unlock()
		probeCalls++
		if probeCalls == 1 {
			// Pre-transfer snapshot
			return network.TCPHealthInfo{
				Supported: true, Established: true, RTO: 250 * time.Millisecond, RTT: 50 * time.Millisecond,
				SndCwnd: 10, Unacked: 0, TotalRetrans: 2,
			}
		}
		// Post-ACK snapshot: Unacked==0 and cwnd==6 (ClassifyTCPHealth alone would say healthy),
		// but TotalRetrans jumped by +6 during the probe!
		return network.TCPHealthInfo{
			Supported: true, Established: true, RTO: 800 * time.Millisecond, RTT: 200 * time.Millisecond,
			SndCwnd: 6, Unacked: 0, TotalRetrans: 8,
		}
	}

	sCli, rawCli, cleanup := newTestClientSmux(t)
	defer cleanup()
	entry := &clientSessionEntry{id: 77, session: sCli, rawConn: rawCli}

	// Pair a real smux stream over net.Pipe via smux client/server to exercise handleProbeStream directly.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	smuxCfg := smux.DefaultConfig()
	smuxCfg.KeepAliveDisabled = true
	srvSmux, err := smux.Client(c1, smuxCfg)
	if err != nil {
		t.Fatalf("smux.Client: %v", err)
	}
	defer srvSmux.Close()
	cliSmux, err := smux.Server(c2, smuxCfg)
	if err != nil {
		t.Fatalf("smux.Server: %v", err)
	}
	defer cliSmux.Close()

	go func() {
		st, err := cliSmux.AcceptStream()
		if err != nil {
			return
		}
		w.handleProbeStream(entry, st)
	}()

	st, err := srvSmux.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer st.Close()
	levelByte, err := utils.RunSyntheticProbe(st, 8*1024, 3*time.Second)
	if err != nil {
		t.Fatalf("RunSyntheticProbe: %v", err)
	}
	if network.TCPHealthLevel(levelByte) != network.TCPHealthDegraded {
		t.Fatalf("expected high TotalRetrans delta (+6) during probe to report TCPHealthDegraded, got %d", levelByte)
	}

	// 3. Missing BOTH pre and post TCP_INFO on a known WAN-capable socket must still report ProbeStatusUnavailable.
	cachedWAN := network.TCPHealthInfo{Supported: true, Established: true, Loopback: false, SndCwnd: 10}
	entry.lastTCPInfo.Store(&cachedWAN)
	client.tcpProbe = func(net.Conn) network.TCPHealthInfo {
		return network.TCPHealthInfo{Supported: false}
	}
	go func() {
		st2, err := cliSmux.AcceptStream()
		if err != nil {
			return
		}
		w.handleProbeStream(entry, st2)
	}()
	st2, err := srvSmux.OpenStream()
	if err != nil {
		t.Fatalf("OpenStream 2: %v", err)
	}
	defer st2.Close()
	levelByte2, err := utils.RunSyntheticProbe(st2, 4*1024, 3*time.Second)
	if err != nil {
		t.Fatalf("RunSyntheticProbe 2: %v", err)
	}
	if levelByte2 != utils.ProbeStatusUnavailable {
		t.Fatalf("expected ProbeStatusUnavailable (0xff) when both pre/post WAN TCP_INFO fail on known-WAN socket, got 0x%x", levelByte2)
	}

	// 4. Pending eviction queue retains unacknowledged batches across reconnects until SG_SessionEvictAck arrives,
	// splits >256 IDs into chunks, ignores stale-epoch regressions, and reconciles on overflow (>1024).
	w.setControlWriteChan(nil)
	ids := make([]uint64, 300)
	for i := range ids {
		ids[i] = uint64(i + 1)
	}
	w.enqueueSessionEvicts(1, utils.EvictReasonTCPSevere, ids)
	outCh := make(chan []byte, 8)
	w.setControlWriteChan(outCh)
	w.flushPendingEvicts()

	seen := make(map[uint64]bool, 300)
	var seqs []uint32
	for len(outCh) > 0 {
		frame := <-outCh
		reason, seq, gotIDs, ok := utils.DecodeSessionEvict(frame)
		if !ok || reason != utils.EvictReasonTCPSevere || seq == 0 {
			t.Fatalf("unexpected flushed evict frame: reason=%d seq=%d ok=%v", reason, seq, ok)
		}
		seqs = append(seqs, seq)
		for _, id := range gotIDs {
			seen[id] = true
		}
	}
	if len(seqs) != 2 || len(seen) != 300 {
		t.Fatalf("expected 300 queued evictions flushed in 2 chunks (256+44), got batches=%d uniqueIDs=%d", len(seqs), len(seen))
	}

	// Simulate same-epoch reconnect BEFORE ack: resetInFlightEvicts + flushPendingEvicts MUST re-deliver all 300 IDs!
	w.resetInFlightEvicts()
	w.flushPendingEvicts()
	var retrySeqs []uint32
	retryCount := 0
	for len(outCh) > 0 {
		frame := <-outCh
		_, seq, gotIDs, ok := utils.DecodeSessionEvict(frame)
		if !ok {
			t.Fatalf("invalid retried evict frame")
		}
		retrySeqs = append(retrySeqs, seq)
		retryCount += len(gotIDs)
	}
	if retryCount != 300 {
		t.Fatalf("expected all 300 unacknowledged IDs retried after reconnect, got %d", retryCount)
	}
	// Acknowledge both batches -> queue becomes empty!
	for _, seq := range retrySeqs {
		w.ackSessionEvictBatch(seq)
	}
	w.resetInFlightEvicts()
	w.flushPendingEvicts()
	if len(outCh) != 0 {
		t.Fatalf("expected 0 pending evictions after ack, got %d frames", len(outCh))
	}

	// Overflow > 1024 triggers epoch advancement reconciliation instead of silently dropping IDs!
	epochBefore, _ := w.currentEpoch()
	w.setControlWriteChan(nil)
	huge := make([]uint64, 1025)
	for i := range huge {
		huge[i] = uint64(i + 1)
	}
	w.enqueueSessionEvicts(epochBefore, utils.EvictReasonTCPSevere, huge)
	epochAfter, _ := w.currentEpoch()
	if epochAfter <= epochBefore {
		t.Fatalf("expected >1024 eviction overflow to trigger epoch bump reconciliation (before=%d after=%d)", epochBefore, epochAfter)
	}
	// Stale old-epoch eviction call must NOT roll back pendingEvictEpoch or wipe newer entries!
	w.enqueueSessionEvicts(epochAfter, utils.EvictReasonTCPSevere, []uint64{9001})
	w.enqueueSessionEvicts(epochBefore, utils.EvictReasonClosed, []uint64{1})
	w.setControlWriteChan(outCh)
	w.flushPendingEvicts()
	if len(outCh) != 1 {
		t.Fatalf("expected newer-epoch eviction 9001 preserved after stale-epoch call, got %d frames", len(outCh))
	}
	<-outCh

	// 5. Server restart healthy sync (onServerPathStateSync(false)) clears serverDemoted without wiping
	// active local WAN eviction throttling, and clears throttling completely when no recent evictions remain.
	w.evictThrottle.recordEvictions(now, 2, 0, 4, 0)
	w.evictThrottle.markServerDemoted()
	w.onServerPathStateSync(false)
	if !w.evictThrottle.isThrottled() {
		t.Fatalf("connect-time healthy sync must preserve active local WAN eviction throttle while recent evictions exist")
	}
	// Once local eviction window expires (no recent evictions) and server reports healthy, throttle clears cleanly.
	now = now.Add(60 * time.Second)
	w.onServerPathStateSync(false)
	if w.evictThrottle.isThrottled() || w.effectiveBasePool() != 4 {
		t.Fatalf("expected server healthy sync after eviction window to clear throttle and restore pool=4")
	}
	// Pure serverDemoted (no local evictions) clears immediately on server healthy sync (server restart scenario).
	w.evictThrottle.markServerDemoted()
	w.onServerPathStateSync(false)
	if w.evictThrottle.isThrottled() || w.effectiveBasePool() != 4 {
		t.Fatalf("expected server restart healthy sync to clear serverDemoted immediately")
	}

	// 6. hasIdleSession allows dialing a dedicated probe socket even when >=2 sessions are busy!
	sA, rA, cA := newTestClientSmux(t)
	defer cA()
	sB, rB, cB := newTestClientSmux(t)
	defer cB()
	eA := &clientSessionEntry{id: 801, session: sA, rawConn: rA}
	eB := &clientSessionEntry{id: 802, session: sB, rawConn: rB}
	eA.activeStreams.Store(1)
	eB.activeStreams.Store(1)
	w.sessMu.Lock()
	w.sessions = map[*smux.Session]*clientSessionEntry{sA: eA, sB: eB}
	w.sessMu.Unlock()
	if w.hasIdleSession() {
		t.Fatalf("expected hasIdleSession=false when both sessions carry active streams")
	}
	eB.activeStreams.Store(0)
	if !w.hasIdleSession() {
		t.Fatalf("expected hasIdleSession=true when session B is idle")
	}
}
