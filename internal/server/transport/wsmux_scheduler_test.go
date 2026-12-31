package transport

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/musix/backhaul/internal/utils/network"
	"github.com/xtaci/smux"
)

func newTestSmuxPair(t *testing.T) (*smux.Session, net.Conn, func()) {
	t.Helper()
	c1, c2 := net.Pipe()
	cfg := smux.DefaultConfig()
	cfg.KeepAliveDisabled = true

	clientSess, err := smux.Client(c1, cfg)
	if err != nil {
		_ = c1.Close()
		_ = c2.Close()
		t.Fatalf("smux.Client: %v", err)
	}
	serverSess, err := smux.Server(c2, cfg)
	if err != nil {
		_ = clientSess.Close()
		_ = c1.Close()
		_ = c2.Close()
		t.Fatalf("smux.Server: %v", err)
	}
	cleanup := func() {
		_ = clientSess.Close()
		_ = serverSess.Close()
		_ = c1.Close()
		_ = c2.Close()
	}
	return clientSess, c1, cleanup
}

func registerTestPath(sc *pathScheduler, name string, priority, weight, basePool int) chan struct{} {
	accepted, _, reqCh, _, _, _ := sc.registerControl(
		name, "test-client", 1, priority, weight, basePool, nil, func() {},
	)
	if !accepted {
		panic("registerControl unexpectedly rejected")
	}
	return reqCh
}

func TestAcquireSessionRoundRobinAvoidsBlackholeMagnet(t *testing.T) {
	sc := newPathSchedulerWithOptions(schedulerOptions{
		tcpProbe: func(net.Conn) network.TCPHealthInfo { return network.TCPHealthInfo{} },
	})
	defer sc.closeAll()

	registerTestPath(sc, "p1", 1, 1, 3)

	var sessions []*trackedSession
	for i := 0; i < 3; i++ {
		sess, raw, cleanup := newTestSmuxPair(t)
		defer cleanup()
		ts := sc.addSession("p1", "test-client", 1, 1, 1, 3, raw, sess, 16)
		sessions = append(sessions, ts)
	}

	// Simulate issue #3: session 0 is wedged (0 active streams because callers
	// timed out), while healthy sessions 1 and 2 carry live streams.
	sessions[1].activeStreams.Store(4)
	sessions[2].activeStreams.Store(3)

	counts := make(map[uint64]int)
	for i := 0; i < 6; i++ {
		ts, _, res := sc.acquireSession(true, nil)
		if res != acquireOK || ts == nil {
			t.Fatalf("acquireSession %d failed: res=%v", i, res)
		}
		counts[ts.id]++
		ts.releaseStream()
	}

	for idx, ts := range sessions {
		if counts[ts.id] != 2 {
			t.Fatalf("expected session[%d] (id=%d) to be chosen 2 times in round-robin, got %d (all=%v)",
				idx, ts.id, counts[ts.id], counts)
		}
	}
}

func TestAcquireSessionSkipsPenalizedAndPrefersHealthyPaths(t *testing.T) {
	sc := newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown: 1 * time.Millisecond,
		tcpProbe:      func(net.Conn) network.TCPHealthInfo { return network.TCPHealthInfo{} },
	})
	defer sc.closeAll()

	registerTestPath(sc, "path-a", 1, 1, 3)
	registerTestPath(sc, "path-b", 1, 1, 1)

	var aSess []*trackedSession
	for i := 0; i < 3; i++ {
		sess, raw, cleanup := newTestSmuxPair(t)
		defer cleanup()
		aSess = append(aSess, sc.addSession("path-a", "test-client", 1, 1, 1, 3, raw, sess, 16))
	}
	bSessRaw, bRaw, bCleanup := newTestSmuxPair(t)
	defer bCleanup()
	bSess := sc.addSession("path-b", "test-client", 1, 1, 1, 1, bRaw, bSessRaw, 16)

	// Penalize session 0 on path-a via cooldown; keep path-b busy so path-a is selected.
	aSess[0].cooldownUntilNs.Store(time.Now().Add(time.Minute).UnixNano())
	bSess.activeStreams.Store(8)

	// Verify path-a rotates cleanly between healthy sessions 1 and 2 without ever picking cooled-down 0.
	var pickedIDs []uint64
	for i := 0; i < 4; i++ {
		ts, _, res := sc.acquireSession(true, nil)
		if res != acquireOK {
			t.Fatalf("acquireSession %d failed: %v", i, res)
		}
		if ts.id == aSess[0].id {
			t.Fatalf("cooled-down session 0 was selected while healthy sessions existed")
		}
		pickedIDs = append(pickedIDs, ts.id)
		ts.releaseStream()
	}
	if pickedIDs[0] == pickedIDs[1] || pickedIDs[1] == pickedIDs[2] || pickedIDs[2] == pickedIDs[3] {
		t.Fatalf("expected strict alternation between healthy sessions 1 and 2, got %v", pickedIDs)
	}

	// Penalize the remaining sessions on path-a (suspect stream and tcpDegraded).
	// Even though path-a has 0 active streams and path-b has 8, acquireSession
	// must prefer healthy path-b over all-penalized path-a.
	aSess[1].suspectStreams.Store(1)
	aSess[2].tcpDegraded.Store(true)

	ts, _, res := sc.acquireSession(true, nil)
	if res != acquireOK || ts.id != bSess.id {
		t.Fatalf("expected healthy path-b (id=%d) to beat all-penalized path-a, got id=%v res=%v", bSess.id, ts, res)
	}
	ts.releaseStream()

	// When every path is penalized, acquireSession still falls back to the least-damaged
	// session and requests scale-up so the client dials a fresh socket.
	bSess.tcpDegraded.Store(true)
	bSess.consecutiveStalls.Store(2)
	aSess[1].consecutiveStalls.Store(0)
	aSess[2].consecutiveStalls.Store(1)

	ts, scaleTargets, res := sc.acquireSession(true, nil)
	if res != acquireOK || ts == nil {
		t.Fatalf("expected fallback acquisition when all sessions penalized, got res=%v", res)
	}
	if len(scaleTargets) == 0 {
		t.Fatalf("expected scale-up request when falling back to a penalized session")
	}
	ts.releaseStream()
}

func TestRecordSessionStallCooldownRecoveryAndEviction(t *testing.T) {
	var (
		mu       sync.Mutex
		probeMap = make(map[net.Conn]network.TCPHealthInfo)
	)
	sc := newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown:        1 * time.Millisecond,
		stallCooldown:        200 * time.Millisecond,
		maxStallsBeforeEvict: 2,
		tcpProbe: func(c net.Conn) network.TCPHealthInfo {
			mu.Lock()
			defer mu.Unlock()
			return probeMap[c]
		},
	})
	defer sc.closeAll()

	registerTestPath(sc, "p1", 1, 1, 2)

	s0, r0, c0 := newTestSmuxPair(t)
	defer c0()
	s1, r1, c1 := newTestSmuxPair(t)
	defer c1()
	ts0 := sc.addSession("p1", "test-client", 1, 1, 1, 2, r0, s0, 16)
	ts1 := sc.addSession("p1", "test-client", 1, 1, 1, 2, r1, s1, 16)

	now := time.Now()

	// Progress recorded after stream start suppresses false stall strikes.
	ts0.recordRemoteProgress(now.UnixNano())
	if res := sc.recordSessionStall(ts0, now, now.Add(-100*time.Millisecond).UnixNano()); res.evicted || res.strikes != 0 {
		t.Fatalf("expected stall to be ignored when session had recent remote progress, got %+v", res)
	}

	// Strike 1 with healthy TCP_INFO puts ts0 on cooldown without evicting.
	res1 := sc.recordSessionStall(ts0, now, now.Add(time.Millisecond).UnixNano())
	if res1.evicted || res1.strikes != 1 || res1.cooldown <= 0 {
		t.Fatalf("expected strike 1 cooldown without eviction, got %+v", res1)
	}
	if !ts0.isPenalized(now.UnixNano()) {
		t.Fatalf("expected ts0 to be penalized during cooldown")
	}

	// Remote progress clears strikes and cooldown completely.
	ts0.recordRemoteProgress(now.Add(2 * time.Millisecond).UnixNano())
	if ts0.isPenalized(now.UnixNano()) || ts0.consecutiveStalls.Load() != 0 {
		t.Fatalf("expected remote progress to reset stalls and cooldown")
	}

	// Two consecutive stalls without progress evict ts0.
	after := now.Add(5 * time.Millisecond)
	r1Stall := sc.recordSessionStall(ts0, after, after.UnixNano())
	if r1Stall.evicted || r1Stall.strikes != 1 {
		t.Fatalf("expected first strike to cool down, got %+v", r1Stall)
	}
	r2Stall := sc.recordSessionStall(ts0, after.Add(time.Second), after.Add(time.Second).UnixNano())
	if !r2Stall.evicted || r2Stall.strikes != 2 || !ts0.closed.Load() {
		t.Fatalf("expected second consecutive stall to evict ts0, got %+v", r2Stall)
	}

	// First stall corroborated by degraded TCP_INFO evicts ts1 immediately and queues scale-up
	// since p1 now has 0 live sessions left.
	mu.Lock()
	probeMap[r1] = network.TCPHealthInfo{Supported: true, Established: true, RTO: 3500 * time.Millisecond, SndCwnd: 2}
	mu.Unlock()

	rCorrob := sc.recordSessionStall(ts1, after.Add(2*time.Second), after.Add(2*time.Second).UnixNano())
	if !rCorrob.evicted || rCorrob.strikes != 1 || !ts1.closed.Load() {
		t.Fatalf("expected TCP_INFO-corroborated stall to evict immediately, got %+v", rCorrob)
	}
	if len(rCorrob.scaleTargets) == 0 {
		t.Fatalf("expected scale-up request when evicting the last session on a path")
	}

	rep := sc.snapshot()
	if len(rep.Paths) != 1 {
		t.Fatalf("expected 1 path in snapshot, got %+v", rep.Paths)
	}
	if rep.Paths[0].StalledStreams != 4 || rep.Paths[0].StallEvictions != 2 || rep.Paths[0].TCPEvictions != 0 {
		t.Fatalf("unexpected stall/eviction counters: %+v", rep.Paths[0])
	}
}

func TestProbeSessionsHealthEvictionPolicy(t *testing.T) {
	var (
		mu       sync.Mutex
		probeMap = make(map[net.Conn]network.TCPHealthInfo)
	)
	sc := newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown:         1 * time.Millisecond,
		tcpDegradedEvictTicks: 3,
		tcpProbe: func(c net.Conn) network.TCPHealthInfo {
			mu.Lock()
			defer mu.Unlock()
			return probeMap[c]
		},
	})
	defer sc.closeAll()

	registerTestPath(sc, "p1", 1, 1, 3)

	s0, r0, c0 := newTestSmuxPair(t)
	defer c0()
	s1, r1, c1 := newTestSmuxPair(t)
	defer c1()
	s2, r2, c2 := newTestSmuxPair(t)
	defer c2()
	ts0 := sc.addSession("p1", "test-client", 1, 1, 1, 3, r0, s0, 16)
	ts1 := sc.addSession("p1", "test-client", 1, 1, 1, 3, r1, s1, 16)
	ts2 := sc.addSession("p1", "test-client", 1, 1, 1, 3, r2, s2, 16)

	healthyInfo := network.TCPHealthInfo{Supported: true, Established: true, RTO: 250 * time.Millisecond, SndCwnd: 10}
	degradedInfo := network.TCPHealthInfo{Supported: true, Established: true, RTO: 3200 * time.Millisecond, SndCwnd: 2}
	severeInfo := network.TCPHealthInfo{Supported: true, Established: true, RTO: 5 * time.Second, SndCwnd: 2, Unacked: 2, Backoff: 3}

	mu.Lock()
	probeMap[r0] = severeInfo
	probeMap[r1] = degradedInfo
	probeMap[r2] = healthyInfo
	mu.Unlock()

	// Tick 1: severe ts0 evicted immediately; degraded ts1 marked degraded (tick 1/3); healthy ts2 untouched.
	ev1, _ := sc.probeSessionsHealth()
	if len(ev1) != 1 || ev1[0].sessionID != ts0.id || !ts0.closed.Load() {
		t.Fatalf("expected tick 1 to evict only severe ts0, got %+v", ev1)
	}
	if !ts1.tcpDegraded.Load() || ts1.closed.Load() {
		t.Fatalf("expected ts1 to be marked degraded but not yet evicted on tick 1")
	}

	// Tick 2: degraded ts1 still alive (tick 2/3).
	if ev2, _ := sc.probeSessionsHealth(); len(ev2) != 0 {
		t.Fatalf("expected no eviction on tick 2, got %+v", ev2)
	}

	// Tick 3: degraded ts1 evicted because healthy sibling ts2 exists.
	ev3, _ := sc.probeSessionsHealth()
	if len(ev3) != 1 || ev3[0].sessionID != ts1.id || !ts1.closed.Load() {
		t.Fatalf("expected tick 3 to evict persistent degraded ts1, got %+v", ev3)
	}
	if ts2.closed.Load() || ts2.tcpDegraded.Load() {
		t.Fatalf("expected healthy ts2 to remain live and healthy")
	}

	// If ALL remaining sessions (just ts2) appear degraded with 0 healthy siblings and
	// 0 stream stalls (e.g., whole WAN link degraded), do not blindly evict the last session.
	mu.Lock()
	probeMap[r2] = degradedInfo
	mu.Unlock()
	for i := 0; i < 5; i++ {
		if ev, _ := sc.probeSessionsHealth(); len(ev) != 0 {
			t.Fatalf("expected no eviction when all sessions look equally degraded with 0 stalls, got %+v", ev)
		}
	}
	if ts2.closed.Load() {
		t.Fatalf("ts2 should remain live when no healthy sibling exists and no stream stalled")
	}

	// Recovery clears degraded state and tick counter.
	mu.Lock()
	probeMap[r2] = healthyInfo
	mu.Unlock()
	sc.probeSessionsHealth()
	if ts2.tcpDegraded.Load() || ts2.tcpDegradedTicks.Load() != 0 {
		t.Fatalf("expected healthy probe to clear tcpDegraded and ticks")
	}

	// Severe wedge on the last session DOES evict and queues scale-up so the client dials a fresh socket.
	mu.Lock()
	probeMap[r2] = severeInfo
	mu.Unlock()
	evLast, scaleTargets := sc.probeSessionsHealth()
	if len(evLast) != 1 || evLast[0].sessionID != ts2.id || !ts2.closed.Load() {
		t.Fatalf("expected severe probe to evict last session ts2, got %+v", evLast)
	}
	if len(scaleTargets) == 0 {
		t.Fatalf("expected scale-up request when evicting the last session on a path")
	}

	rep := sc.snapshot()
	if rep.Paths[0].TCPEvictions != 3 {
		t.Fatalf("expected TCPEvictions=3, got %d", rep.Paths[0].TCPEvictions)
	}
}

func TestSchedulerSnapshotHealthCountsAndLoopbackExclusion(t *testing.T) {
	var (
		mu       sync.Mutex
		probeMap = make(map[net.Conn]network.TCPHealthInfo)
	)
	sc := newPathSchedulerWithOptions(schedulerOptions{
		tcpProbe: func(c net.Conn) network.TCPHealthInfo {
			mu.Lock()
			defer mu.Unlock()
			return probeMap[c]
		},
	})
	defer sc.closeAll()

	registerTestPath(sc, "wan", 1, 1, 4)
	registerTestPath(sc, "proxied", 2, 1, 2)

	var wanSessions []*trackedSession
	var wanConns []net.Conn
	for i := 0; i < 4; i++ {
		s, r, cleanup := newTestSmuxPair(t)
		defer cleanup()
		wanSessions = append(wanSessions, sc.addSession("wan", "test-client", 1, 1, 1, 4, r, s, 16))
		wanConns = append(wanConns, r)
	}

	var lbConns []net.Conn
	for i := 0; i < 2; i++ {
		s, r, cleanup := newTestSmuxPair(t)
		defer cleanup()
		sc.addSession("proxied", "test-client", 1, 2, 1, 2, r, s, 16)
		lbConns = append(lbConns, r)
	}

	// Put the 4 WAN sessions into distinct mutually-exclusive health states:
	// [0] healthy, [1] suspect, [2] cooldown, [3] degraded (takes precedence over cooldown/suspect).
	wanSessions[1].suspectStreams.Store(1)
	wanSessions[2].cooldownUntilNs.Store(time.Now().Add(10 * time.Second).UnixNano())
	wanSessions[3].tcpDegraded.Store(true)
	wanSessions[3].cooldownUntilNs.Store(time.Now().Add(10 * time.Second).UnixNano())

	mu.Lock()
	probeMap[wanConns[0]] = network.TCPHealthInfo{Supported: true, Established: true, SndCwnd: 20, RTT: 40 * time.Millisecond, RTO: 250 * time.Millisecond, TotalRetrans: 1}
	probeMap[wanConns[1]] = network.TCPHealthInfo{Supported: true, Established: true, SndCwnd: 10, RTT: 80 * time.Millisecond, RTO: 400 * time.Millisecond, Unacked: 2, TotalRetrans: 3}
	probeMap[wanConns[2]] = network.TCPHealthInfo{Supported: true, Established: true, SndCwnd: 8, RTT: 100 * time.Millisecond, RTO: 600 * time.Millisecond, Retrans: 1, TotalRetrans: 5}
	probeMap[wanConns[3]] = network.TCPHealthInfo{Supported: true, Established: true, SndCwnd: 2, RTT: 1200 * time.Millisecond, RTO: 3500 * time.Millisecond, Unacked: 3, Retrans: 2, TotalRetrans: 20, Lost: 1, Backoff: 2}
	for _, r := range lbConns {
		probeMap[r] = network.TCPHealthInfo{Supported: true, Established: true, Loopback: true, SndCwnd: 10, RTT: 50 * time.Microsecond, RTO: 200 * time.Millisecond}
	}
	mu.Unlock()

	rep := sc.snapshot()
	if len(rep.Paths) != 2 {
		t.Fatalf("expected 2 paths, got %d", len(rep.Paths))
	}

	wan := rep.Paths[0]
	if wan.Name != "wan" || wan.ActiveSessions != 4 ||
		wan.HealthySessions != 1 || wan.SuspectSessions != 1 || wan.CooldownSessions != 1 || wan.DegradedSessions != 1 {
		t.Fatalf("unexpected WAN session health breakdown: %+v", wan)
	}
	if !wan.HasTCPInfo || wan.TCPLoopbackOnly {
		t.Fatalf("expected WAN HasTCPInfo=true and TCPLoopbackOnly=false, got %+v", wan)
	}
	// Sorted cwnds: [2, 8, 10, 20] -> median = 9, min = 2.
	// Sorted RTTs: [40, 80, 100, 1200] -> median = 90, max = 1200.
	if wan.TCPCwndMedian != 9 || wan.TCPCwndMin != 2 || wan.TCPRTTMsMedian != 90 || wan.TCPRTTMsMax != 1200 || wan.TCPRTOMsMax != 3500 {
		t.Fatalf("unexpected WAN TCP aggregates: %+v", wan)
	}
	if wan.TCPUnackedSum != 5 || wan.TCPRetransSum != 3 || wan.TCPTotalRetransSum != 29 || wan.TCPLostSum != 1 || wan.TCPMaxBackoff != 2 {
		t.Fatalf("unexpected WAN TCP sums: %+v", wan)
	}

	proxied := rep.Paths[1]
	if proxied.Name != "proxied" || proxied.ActiveSessions != 2 || proxied.HealthySessions != 2 {
		t.Fatalf("unexpected proxied path snapshot: %+v", proxied)
	}
	if proxied.HasTCPInfo || !proxied.TCPLoopbackOnly {
		t.Fatalf("expected loopback-only path to set HasTCPInfo=false and TCPLoopbackOnly=true, got %+v", proxied)
	}
	if len(proxied.Sessions) != 2 || !proxied.Sessions[0].Loopback || !proxied.Sessions[0].HasTCPInfo {
		t.Fatalf("expected per-session loopback TCP info in /api/paths Sessions, got %+v", proxied.Sessions)
	}
}

func TestStreamHealthObserverSuspectSuppressedAndSupersededByProgress(t *testing.T) {
	sc := newPathSchedulerWithOptions(schedulerOptions{
		tcpProbe: func(net.Conn) network.TCPHealthInfo { return network.TCPHealthInfo{} },
	})
	defer sc.closeAll()
	registerTestPath(sc, "p1", 1, 1, 1)

	s0, r0, c0 := newTestSmuxPair(t)
	defer c0()
	ts := sc.addSession("p1", "test-client", 1, 1, 1, 1, r0, s0, 16)

	// Case 1: remote progress arrives AFTER first local data, BEFORE suspect timer fires -> markSuspect skipped.
	obs1 := newStreamHealthObserver(ts, 50*time.Millisecond)
	obs1.onFirstLocalData()
	ts.recordRemoteProgress(time.Now().Add(time.Millisecond).UnixNano())
	time.Sleep(90 * time.Millisecond)
	if ts.hasActiveSuspect() || ts.suspectStreams.Load() != 0 {
		t.Fatalf("expected markSuspect to be suppressed when session already made remote progress")
	}
	obs1.clearSuspect()

	// Case 2: stream becomes suspect first, then another stream records remote progress ->
	// penalty is immediately superseded and snapshot reports healthy.
	obs2 := newStreamHealthObserver(ts, 30*time.Millisecond)
	obs2.onFirstLocalData()
	time.Sleep(70 * time.Millisecond)
	if !ts.hasActiveSuspect() || !ts.isPenalized(time.Now().UnixNano()) {
		t.Fatalf("expected ts to be suspect before remote progress")
	}
	ts.recordRemoteProgress(time.Now().Add(time.Millisecond).UnixNano())
	if ts.hasActiveSuspect() || ts.isPenalized(time.Now().UnixNano()) {
		t.Fatalf("expected subsequent remote progress to supersede in-flight suspect penalty")
	}
	rep := sc.snapshot()
	if rep.Paths[0].HealthySessions != 1 || rep.Paths[0].SuspectSessions != 0 || rep.Paths[0].Sessions[0].Health != "healthy" {
		t.Fatalf("expected snapshot to report healthy after progress superseded suspect, got %+v", rep.Paths[0])
	}
	obs2.clearSuspect()
}

func TestSelectSessionFallbackPrefersNonTCPDegraded(t *testing.T) {
	sc := newPathSchedulerWithOptions(schedulerOptions{
		tcpProbe: func(net.Conn) network.TCPHealthInfo { return network.TCPHealthInfo{} },
	})
	defer sc.closeAll()
	registerTestPath(sc, "p1", 1, 1, 2)

	s0, r0, c0 := newTestSmuxPair(t)
	defer c0()
	s1, r1, c1 := newTestSmuxPair(t)
	defer c1()
	ts0 := sc.addSession("p1", "test-client", 1, 1, 1, 2, r0, s0, 16)
	ts1 := sc.addSession("p1", "test-client", 1, 1, 1, 2, r1, s1, 16)

	// Session 0 is kernel-confirmed tcpDegraded; session 1 only has an uncorroborated suspect stream.
	ts0.tcpDegraded.Store(true)
	ts1.markSuspect(time.Now().UnixNano())

	for i := 0; i < 4; i++ {
		ts, _, res := sc.acquireSession(true, nil)
		if res != acquireOK || ts.id != ts1.id {
			t.Fatalf("iteration %d: expected non-tcpDegraded suspect session %d over tcpDegraded %d, got %v (res=%v)", i, ts1.id, ts0.id, ts, res)
		}
		ts.releaseStream()
	}
}

func TestRecordSessionStallIndependentWindows(t *testing.T) {
	sc := newPathSchedulerWithOptions(schedulerOptions{
		stallCooldown:        200 * time.Millisecond,
		maxStallsBeforeEvict: 2,
		tcpProbe:             func(net.Conn) network.TCPHealthInfo { return network.TCPHealthInfo{} },
	})
	defer sc.closeAll()
	registerTestPath(sc, "p1", 1, 1, 1)

	s0, r0, c0 := newTestSmuxPair(t)
	defer c0()
	ts := sc.addSession("p1", "test-client", 1, 1, 1, 1, r0, s0, 16)

	t0 := time.Now()
	// Two concurrent streams started in the same burst window (t0 and t0+10ms) both fail at t0+2s.
	r1 := sc.recordSessionStall(ts, t0.Add(2*time.Second), t0.UnixNano())
	if r1.evicted || r1.strikes != 1 {
		t.Fatalf("expected strike 1 cooldown, got %+v", r1)
	}
	r2 := sc.recordSessionStall(ts, t0.Add(2100*time.Millisecond), t0.Add(10*time.Millisecond).UnixNano())
	if r2.evicted || r2.strikes != 1 || ts.closed.Load() {
		t.Fatalf("expected overlapping burst stall not to double-strike or evict, got %+v", r2)
	}

	// An independent stream started AFTER the first stall (t0+3s) stalls -> strike 2 -> evicted.
	r3 := sc.recordSessionStall(ts, t0.Add(5*time.Second), t0.Add(3*time.Second).UnixNano())
	if !r3.evicted || r3.strikes != 2 || !ts.closed.Load() {
		t.Fatalf("expected independent second stall window to evict, got %+v", r3)
	}
}

func TestProbeSessionsHealthHealthyCountIgnoresUnsupportedAndPenalized(t *testing.T) {
	var (
		mu       sync.Mutex
		probeMap = make(map[net.Conn]network.TCPHealthInfo)
	)
	sc := newPathSchedulerWithOptions(schedulerOptions{
		tcpDegradedEvictTicks: 3,
		tcpProbe: func(c net.Conn) network.TCPHealthInfo {
			mu.Lock()
			defer mu.Unlock()
			return probeMap[c]
		},
	})
	defer sc.closeAll()
	registerTestPath(sc, "p1", 1, 1, 3)

	s0, r0, c0 := newTestSmuxPair(t)
	defer c0()
	s1, r1, c1 := newTestSmuxPair(t)
	defer c1()
	s2, r2, c2 := newTestSmuxPair(t)
	defer c2()
	ts0 := sc.addSession("p1", "test-client", 1, 1, 1, 3, r0, s0, 16)
	ts1 := sc.addSession("p1", "test-client", 1, 1, 1, 3, r1, s1, 16)
	ts2 := sc.addSession("p1", "test-client", 1, 1, 1, 3, r2, s2, 16)

	degradedInfo := network.TCPHealthInfo{Supported: true, Established: true, RTO: 3200 * time.Millisecond, SndCwnd: 2}
	healthyInfo := network.TCPHealthInfo{Supported: true, Established: true, RTO: 200 * time.Millisecond, SndCwnd: 10}

	// ts0 is degraded; ts1 probe fails/unsupported; ts2 has healthy TCP_INFO but is in stall cooldown.
	// Neither ts1 nor ts2 should count as a healthy sibling, so ts0 must NOT be evicted.
	ts2.cooldownUntilNs.Store(time.Now().Add(time.Minute).UnixNano())
	mu.Lock()
	probeMap[r0] = degradedInfo
	probeMap[r1] = network.TCPHealthInfo{Supported: false}
	probeMap[r2] = healthyInfo
	mu.Unlock()

	for i := 0; i < 4; i++ {
		if ev, _ := sc.probeSessionsHealth(); len(ev) != 0 {
			t.Fatalf("tick %d: expected no eviction when siblings are unsupported or penalized, got %+v", i+1, ev)
		}
	}
	if ts0.closed.Load() {
		t.Fatalf("ts0 should not be evicted without a truly healthy sibling")
	}

	// Once ts2 leaves cooldown, ts0 is evicted on the next tick.
	ts2.cooldownUntilNs.Store(0)
	ev, _ := sc.probeSessionsHealth()
	if len(ev) != 1 || ev[0].sessionID != ts0.id || !ts0.closed.Load() {
		t.Fatalf("expected ts0 eviction once ts2 is healthy and unpenalized, got %+v", ev)
	}
	_ = ts1
}
