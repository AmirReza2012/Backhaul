package transport

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/musix/backhaul/internal/utils"
	"github.com/musix/backhaul/internal/utils/network"
	"github.com/sirupsen/logrus"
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
	accepted, _, reqCh, _, _, _, _ := sc.registerControl(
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

func TestAcquireSessionFailsOverAcrossTiersWhenPrimaryUnhealthyEvenWithoutSpillover(t *testing.T) {
	sc := newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown: 1 * time.Millisecond,
		tcpProbe:      func(net.Conn) network.TCPHealthInfo { return network.TCPHealthInfo{} },
	})
	defer sc.closeAll()

	reqP1 := registerTestPath(sc, "mlv-ip1", 1, 1, 2)
	registerTestPath(sc, "mlv-ip2", 2, 1, 1)

	p1s0, p1r0, p1c0 := newTestSmuxPair(t)
	defer p1c0()
	p1s1, p1r1, p1c1 := newTestSmuxPair(t)
	defer p1c1()
	p2s0, p2r0, p2c0 := newTestSmuxPair(t)
	defer p2c0()

	ts1a := sc.addSession("mlv-ip1", "test-client", 1, 1, 1, 2, p1r0, p1s0, 4)
	ts1b := sc.addSession("mlv-ip1", "test-client", 1, 1, 1, 2, p1r1, p1s1, 4)
	ts2 := sc.addSession("mlv-ip2", "test-client", 1, 2, 1, 1, p2r0, p2s0, 4)

	// 1. Healthy saturation on tier 1 with spillover=false must HOLD on tier 1 and request scale-up.
	ts1a.activeStreams.Store(4)
	ts1b.activeStreams.Store(4)
	got, scaleTargets, res := sc.acquireSession(false, nil)
	if res != acquireSaturated || got != nil {
		t.Fatalf("healthy saturation with spillover=false: got (%v, %v), want (nil, acquireSaturated)", got, res)
	}
	if len(scaleTargets) != 1 || scaleTargets[0] != reqP1 {
		t.Fatalf("expected scale-up on saturated healthy tier 1, got %v", scaleTargets)
	}

	// 2. Unhealthy saturation (hung penalized streams) with spillover=false MUST fail over to healthy tier 2.
	ts1a.markSuspect(time.Now().UnixNano())
	ts1b.cooldownUntilNs.Store(time.Now().Add(time.Minute).UnixNano())
	got, scaleTargets, res = sc.acquireSession(false, nil)
	if res != acquireOK || got == nil || got.id != ts2.id {
		t.Fatalf("unhealthy saturated tier 1 should fail over to tier 2: got (id=%v, res=%v), want ts2=%d", got, res, ts2.id)
	}
	if len(scaleTargets) != 0 {
		t.Fatalf("must not queue scale-up on unhealthy tier 1 when failing over to tier 2, got %d targets", len(scaleTargets))
	}
	got.releaseStream()

	// 3. Unhealthy tier 1 with free capacity (0 active streams, all penalized) MUST fail over to tier 2 even when spillover=false.
	ts1a.activeStreams.Store(0)
	ts1b.activeStreams.Store(0)
	got, scaleTargets, res = sc.acquireSession(false, nil)
	if res != acquireOK || got == nil || got.id != ts2.id {
		t.Fatalf("unhealthy tier 1 with free capacity should fail over to tier 2: got (id=%v, res=%v), want ts2=%d", got, res, ts2.id)
	}
	if len(scaleTargets) != 0 {
		t.Fatalf("must not spam SG_Chan on unhealthy tier 1 during failover, got %d targets", len(scaleTargets))
	}
	got.releaseStream()

	// 4. Snapshot active_priority_tier must reflect tier 2 while tier 1 has 0 healthy sessions.
	rep := sc.snapshot()
	if rep.ActivePriorityTier != 2 {
		t.Fatalf("snapshot ActivePriorityTier = %d, want 2 while tier 1 is unhealthy", rep.ActivePriorityTier)
	}
	if rep.Paths[0].Name != "mlv-ip1" || rep.Paths[0].State != "degraded" {
		t.Fatalf("expected mlv-ip1 state=degraded when 0 healthy sessions, got %+v", rep.Paths[0])
	}

	// 5. If ALL tiers are unhealthy, scheduler must still fall back (never blackhole).
	ts2.cooldownUntilNs.Store(time.Now().Add(time.Minute).UnixNano())
	got, _, res = sc.acquireSession(false, nil)
	if res != acquireOK || got == nil {
		t.Fatalf("all-unhealthy fallback must still return a session, got (%v, %v)", got, res)
	}
	got.releaseStream()
}

func TestPathCircuitBreakerTripsOnGreyFailureBlocksFreshSessionsAndRecoversViaProbe(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }

	sc := newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown:          1 * time.Millisecond,
		stallCooldown:          50 * time.Millisecond,
		maxStallsBeforeEvict:   2,
		pathEvictionWindow:     30 * time.Second,
		circuitBaseBackoff:     10 * time.Second,
		circuitMaxBackoff:      80 * time.Second,
		circuitStabilityWindow: 60 * time.Second,
		now:                    clock,
		tcpProbe:               func(net.Conn) network.TCPHealthInfo { return network.TCPHealthInfo{} },
	})
	defer sc.closeAll()

	registerTestPath(sc, "mlv-ip1", 1, 1, 4)
	registerTestPath(sc, "mlv-ip2", 2, 1, 1)

	p2s, p2r, p2c := newTestSmuxPair(t)
	defer p2c()
	ts2 := sc.addSession("mlv-ip2", "test-client", 1, 2, 1, 1, p2r, p2s, 8)

	// Start with 4 sessions on mlv-ip1; evict ONLY 1 via stalls -> must NOT trip circuit while 3 siblings are healthy.
	var p1Sessions []*trackedSession
	for i := 0; i < 4; i++ {
		s, r, c := newTestSmuxPair(t)
		defer c()
		p1Sessions = append(p1Sessions, sc.addSession("mlv-ip1", "test-client", 1, 1, 1, 4, r, s, 8))
	}
	sc.recordSessionStall(p1Sessions[0], now, now.UnixNano())
	sc.recordSessionStall(p1Sessions[0], now.Add(time.Second), now.Add(time.Second).UnixNano())
	if rep := sc.snapshot(); rep.Paths[0].CircuitState != "healthy" || rep.ActivePriorityTier != 1 {
		t.Fatalf("single session eviction must not trip path circuit: %+v", rep)
	}

	// Simulate grey-failure eviction storm: 2 more sessions get evicted (3 total within window, >= storm threshold for basePool=4),
	// even while a brand-new "fresh honeymoon" session is added!
	for _, idx := range []int{1, 2} {
		sc.recordSessionStall(p1Sessions[idx], now.Add(2*time.Second), now.Add(2*time.Second).UnixNano())
		sc.recordSessionStall(p1Sessions[idx], now.Add(3*time.Second), now.Add(3*time.Second).UnixNano())
	}
	now = now.Add(3 * time.Second)

	// Add a brand-new unpenalized session on mlv-ip1 (the "freshly dialed healthy session" trap).
	freshS, freshR, freshC := newTestSmuxPair(t)
	defer freshC()
	tsFresh := sc.addSession("mlv-ip1", "test-client", 1, 1, 1, 4, freshR, freshS, 8)

	// Despite tsFresh and p1Sessions[3] being unpenalized, circuit is OPEN so tier 2 MUST serve all traffic.
	got, scaleTargets, res := sc.acquireSession(false, nil)
	if res != acquireOK || got == nil || got.id != ts2.id {
		t.Fatalf("expected circuit-open mlv-ip1 to fail over to mlv-ip2 despite fresh session, got (%v, %v)", got, res)
	}
	if len(scaleTargets) != 0 {
		t.Fatalf("expected no scale-up on circuit-open primary, got %d", len(scaleTargets))
	}
	got.releaseStream()

	rep := sc.snapshot()
	if rep.ActivePriorityTier != 2 {
		t.Fatalf("ActivePriorityTier = %d, want 2 while mlv-ip1 circuit is open", rep.ActivePriorityTier)
	}
	if rep.Paths[0].CircuitState != "open" || rep.Paths[0].State != "degraded" || rep.Paths[0].CircuitTrips != 1 {
		t.Fatalf("unexpected mlv-ip1 circuit snapshot: %+v", rep.Paths[0])
	}

	// Same-clientID /channel reconnect (new epoch) must NOT prematurely clear circuit-open state!
	accepted, _, _, _, _, _, _ := sc.registerControl("mlv-ip1", "test-client", 2, 1, 1, 4, nil, func() {})
	if !accepted {
		t.Fatalf("registerControl epoch 2 rejected")
	}
	epoch2S, epoch2R, epoch2C := newTestSmuxPair(t)
	defer epoch2C()
	tsEpoch2 := sc.addSession("mlv-ip1", "test-client", 2, 1, 1, 4, epoch2R, epoch2S, 8)
	_ = tsFresh

	got, _, res = sc.acquireSession(false, nil)
	if res != acquireOK || got.id != ts2.id {
		t.Fatalf("control reconnect must not reset open circuit before probe passes; got %v", got)
	}
	got.releaseStream()

	// Before baseBackoff (10s) elapses: no probe due.
	now = now.Add(9 * time.Second)
	if probes, _ := sc.takeDueProbes(now); len(probes) != 0 {
		t.Fatalf("expected no probes before backoff elapses, got %+v", probes)
	}

	// At 10s: exactly one probe due on mlv-ip1; second call while in-flight returns none.
	now = now.Add(2 * time.Second)
	probes, _ := sc.takeDueProbes(now)
	if len(probes) != 1 || probes[0].pathName != "mlv-ip1" || probes[0].session.id != tsEpoch2.id {
		t.Fatalf("expected 1 probe on mlv-ip1 tsEpoch2, got %+v", probes)
	}
	if rep := sc.snapshot(); rep.Paths[0].CircuitState != "probing" || rep.Paths[0].ProbesSucceeded != 0 || rep.Paths[0].ProbesTotal != 0 {
		t.Fatalf("expected circuit_state=probing with monotonic 0 completed probes while in flight, got %+v", rep.Paths[0])
	}
	if dupProbes, _ := sc.takeDueProbes(now); len(dupProbes) != 0 {
		t.Fatalf("expected no duplicate probe while already in flight, got %+v", dupProbes)
	}

	// Failed probe (e.g. client reports TCPHealthDegraded trailer!) must evict probed session and DOUBLE backoff (20s).
	sc.completeProbe(probes[0], true, network.TCPHealthDegraded, now)
	if !tsEpoch2.closed.Load() {
		t.Fatalf("expected failed/degraded probe to evict probed session")
	}
	if rep := sc.snapshot(); rep.Paths[0].CircuitState != "open" || rep.Paths[0].ProbeFailures != 1 {
		t.Fatalf("expected circuit back to open after degraded probe, got %+v", rep.Paths[0])
	}

	// Add a replacement session for next probe; verify 15s is still too early (backoff doubled to 20s).
	probe2S, probe2R, probe2C := newTestSmuxPair(t)
	defer probe2C()
	tsProbe2 := sc.addSession("mlv-ip1", "test-client", 2, 1, 1, 4, probe2R, probe2S, 8)
	now = now.Add(15 * time.Second)
	if probes, _ := sc.takeDueProbes(now); len(probes) != 0 {
		t.Fatalf("expected doubled 20s backoff to suppress probe at 15s, got %+v", probes)
	}

	// At +21s: probe is due and PASSES with TCPHealthHealthy -> promotes mlv-ip1 back to tier 1!
	now = now.Add(6 * time.Second)
	probes, _ = sc.takeDueProbes(now)
	if len(probes) != 1 || probes[0].session.id != tsProbe2.id {
		t.Fatalf("expected second probe on tsProbe2, got %+v", probes)
	}
	sc.completeProbe(probes[0], true, network.TCPHealthHealthy, now)

	rep = sc.snapshot()
	if rep.ActivePriorityTier != 1 || rep.Paths[0].CircuitState != "healthy" || rep.Paths[0].State != "up" {
		t.Fatalf("expected mlv-ip1 promoted back to healthy tier 1 after passing probe, got %+v", rep)
	}
	got, _, res = sc.acquireSession(false, nil)
	if res != acquireOK || got.id != tsProbe2.id {
		t.Fatalf("expected traffic to fail back to mlv-ip1 after passing probe, got %v", got)
	}
	got.releaseStream()

	// Anti-flap stability window: tripping again within 60s of promotion must escalate backoff to 40s (not reset to 10s).
	now = now.Add(5 * time.Second)
	sc.recordClientPathHealth("mlv-ip1", nil, utils.PathHealthSignal{
		ActiveSessions:    1,
		HealthySessions:   0,
		DegradedSessions:  1,
		RecentEvictions:   3,
		TotalTCPEvictions: 3,
		HasWANInfo:        true,
		Throttled:         true,
	}, now)
	if rep := sc.snapshot(); rep.Paths[0].CircuitState != "open" || rep.Paths[0].CircuitTrips != 2 {
		t.Fatalf("expected client WAN health signal to trip circuit open, got %+v", rep.Paths[0])
	}
	// Backoff must be 40s (escalated from 20s because within 60s stability window), so at +25s no probe yet!
	if probes, _ := sc.takeDueProbes(now.Add(25 * time.Second)); len(probes) != 0 {
		t.Fatalf("expected stability-window anti-flap backoff (40s) to hold at 25s, got %+v", probes)
	}
	if probes, _ := sc.takeDueProbes(now.Add(41 * time.Second)); len(probes) != 1 {
		t.Fatalf("expected probe due at 41s after escalated 40s backoff, got %+v", probes)
	}
}

func TestClientSessionEvictMaxPoolCapAndPenalizedSurplusDecay(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sc := newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown:      1 * time.Millisecond,
		pathEvictionWindow: 30 * time.Second,
		circuitBaseBackoff: 10 * time.Second,
		now:                func() time.Time { return now },
		tcpProbe:           func(net.Conn) network.TCPHealthInfo { return network.TCPHealthInfo{} },
	})
	defer sc.closeAll()

	registerTestPath(sc, "mlv-ip1", 1, 1, 2)
	sc.setPathMaxPool("mlv-ip1", 4)

	// 1. Client session eviction removes exact matching sessions by clientSessionID and feeds circuit breaker.
	s1, r1, c1 := newTestSmuxPair(t)
	defer c1()
	s2, r2, c2 := newTestSmuxPair(t)
	defer c2()
	s3, r3, c3 := newTestSmuxPair(t)
	defer c3()
	ts1 := sc.addSessionWithClientID("mlv-ip1", "test-client", 1, 1, 1, 2, 4, 101, r1, s1, 8)
	ts2 := sc.addSessionWithClientID("mlv-ip1", "test-client", 1, 1, 1, 2, 4, 102, r2, s2, 8)
	ts3 := sc.addSessionWithClientID("mlv-ip1", "test-client", 1, 1, 1, 2, 4, 103, r3, s3, 8)

	// Clean close (EvictReasonClosed) removes zombie without tripping circuit.
	removed, tripped := sc.recordClientSessionEvict("mlv-ip1", nil, []uint64{101}, utils.EvictReasonClosed, now)
	if removed != 1 || tripped || !ts1.closed.Load() || ts2.closed.Load() {
		t.Fatalf("EvictReasonClosed: removed=%d tripped=%v ts1=%v ts2=%v", removed, tripped, ts1.closed.Load(), ts2.closed.Load())
	}

	// Severe TCP evictions remove exact matching sessions and trip circuit when healthySessions hits 0 with >=2 evictions.
	removed, tripped = sc.recordClientSessionEvict("mlv-ip1", nil, []uint64{102, 103}, utils.EvictReasonTCPSevere, now)
	if removed != 2 || !tripped || !ts2.closed.Load() || !ts3.closed.Load() {
		t.Fatalf("EvictReasonTCPSevere: removed=%d tripped=%v ts2=%v ts3=%v", removed, tripped, ts2.closed.Load(), ts3.closed.Load())
	}
	if rep := sc.snapshot(); rep.Paths[0].ActiveSessions != 0 || rep.Paths[0].CircuitState != "open" {
		t.Fatalf("expected 0 sessions and open circuit after client severe evictions, got %+v", rep.Paths[0])
	}

	// 2. maxPool cap (4): adding a 5th session evicts the worst penalized session first.
	registerTestPath(sc, "capped", 2, 1, 2)
	sc.setPathMaxPool("capped", 4)
	var capSessions []*trackedSession
	for i := 0; i < 4; i++ {
		s, r, c := newTestSmuxPair(t)
		defer c()
		capSessions = append(capSessions, sc.addSessionWithClientID("capped", "test-client", 1, 2, 1, 2, 4, uint64(200+i), r, s, 8))
	}
	capSessions[0].cooldownUntilNs.Store(now.Add(time.Minute).UnixNano())
	capSessions[1].consecutiveStalls.Store(1)
	capSessions[1].cooldownUntilNs.Store(now.Add(time.Minute).UnixNano())

	sExtra, rExtra, cExtra := newTestSmuxPair(t)
	defer cExtra()
	tsExtra := sc.addSessionWithClientID("capped", "test-client", 1, 2, 1, 2, 4, 204, rExtra, sExtra, 8)
	if tsExtra == nil || !capSessions[1].closed.Load() {
		t.Fatalf("expected worst penalized session capSessions[1] to be evicted at maxPool cap")
	}
	if rep := sc.snapshot(); rep.Paths[1].ActiveSessions != 4 {
		t.Fatalf("expected capped path ActiveSessions=4, got %d", rep.Paths[1].ActiveSessions)
	}

	// 3. decaySurplusSessions drains idle penalized surplus sessions even when lastScaleReq is recent.
	sc.mu.Lock()
	sc.paths["capped"].lastScaleReq = now
	sc.mu.Unlock()
	capSessions[2].cooldownUntilNs.Store(now.Add(time.Minute).UnixNano())
	// capSessions[0] and capSessions[2] are both penalized & idle; basePool=2 so both surplus zombies must drain!
	drained := sc.decaySurplusSessions(15 * time.Second)
	if drained != 2 || !capSessions[0].closed.Load() || !capSessions[2].closed.Load() {
		t.Fatalf("expected 2 penalized surplus sessions drained despite recent lastScaleReq, got drained=%d c0=%v c2=%v",
			drained, capSessions[0].closed.Load(), capSessions[2].closed.Load())
	}
	if capSessions[3].closed.Load() || tsExtra.closed.Load() {
		t.Fatalf("healthy baseline sessions must not be drained")
	}
}

func TestStaleProbeSupersededControlFallbackPreferenceAndPostPromotionRace(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sc := newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown:          1 * time.Millisecond,
		pathEvictionWindow:     30 * time.Second,
		circuitBaseBackoff:     10 * time.Second,
		circuitMaxBackoff:      80 * time.Second,
		circuitStabilityWindow: 60 * time.Second,
		now:                    func() time.Time { return now },
		tcpProbe:               func(net.Conn) network.TCPHealthInfo { return network.TCPHealthInfo{} },
	})
	defer sc.closeAll()

	upgrader := websocket.Upgrader{}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer wsSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")

	connA, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial connA: %v", err)
	}
	defer connA.Close()
	connB, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial connB: %v", err)
	}
	defer connB.Close()

	sc.registerControl("p1", "client-A", 1, 1, 1, 2, connA, func() {})
	sc.registerControl("p2", "client-A", 1, 2, 1, 1, connA, func() {})

	s1, r1, c1 := newTestSmuxPair(t)
	defer c1()
	s2, r2, c2 := newTestSmuxPair(t)
	defer c2()
	ts1 := sc.addSessionWithClientID("p1", "client-A", 1, 1, 1, 2, 4, 1, r1, s1, 8)
	ts2 := sc.addSessionWithClientID("p2", "client-A", 1, 2, 1, 1, 4, 1, r2, s2, 8)

	// Trip p1 via client WAN health with TotalTCPEvictions=5.
	sc.recordClientPathHealth("p1", connA, utils.PathHealthSignal{
		ActiveSessions:    1,
		HealthySessions:   0,
		DegradedSessions:  1,
		RecentEvictions:   5,
		TotalTCPEvictions: 5,
		HasWANInfo:        true,
		Throttled:         true,
	}, now)

	// 1. Fallback preference: if p2 (circuitHealthy) has a brief suspect stream while p1 is circuitOpen,
	// acquireSession must prefer non-demoted p2 over circuit-open p1, AND snapshot ActivePriorityTier must match (tier 2).
	ts2.markSuspect(now.UnixNano())
	got, _, res := sc.acquireSession(false, nil)
	if res != acquireOK || got.id != ts2.id {
		t.Fatalf("expected non-demoted tier-2 fallback (ts2=%d) over circuit-open tier-1 (ts1=%d), got %v", ts2.id, ts1.id, got)
	}
	if rep := sc.snapshot(); rep.ActivePriorityTier != 2 {
		t.Fatalf("expected snapshot ActivePriorityTier=2 matching non-demoted fallback, got %d", rep.ActivePriorityTier)
	}
	got.releaseStream()
	ts2.recordRemoteProgress(now.Add(time.Millisecond).UnixNano())

	// 2. Start probe on p1, then reconnect control channel (epoch 2) mid-probe -> stale probe must be ignored!
	now = now.Add(11 * time.Second)
	probes, _ := sc.takeDueProbes(now)
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	sc.registerControl("p1", "client-A", 2, 1, 1, 2, connB, func() {})
	sc.completeProbe(probes[0], false, network.TCPHealthSevere, now)
	if rep := sc.snapshot(); rep.Paths[0].ProbeFailures != 0 || rep.Paths[0].ProbesTotal != 0 {
		t.Fatalf("stale/aborted probe must not increment ProbeFailures or ProbesTotal: %+v", rep.Paths[0])
	}

	// 3. Superseded control connA must NOT evict new epoch/client sessions or trip circuit.
	sNew, rNew, cNew := newTestSmuxPair(t)
	defer cNew()
	tsNew := sc.addSessionWithClientID("p1", "client-A", 2, 1, 1, 2, 4, 1, rNew, sNew, 8)
	if rem, _ := sc.recordClientSessionEvict("p1", connA, []uint64{1}, utils.EvictReasonTCPSevere, now); rem != 0 || tsNew.closed.Load() {
		t.Fatalf("superseded control connA evicted active session #1")
	}

	// 4. Promote p1 via fresh probe, then deliver stale pre-promotion SG_PathHealth (TotalTCPEvictions=5):
	// must NOT re-trip circuit because no NEW evictions occurred since promotion.
	now = now.Add(11 * time.Second)
	probes2, _ := sc.takeDueProbes(now)
	if len(probes2) != 1 {
		t.Fatalf("expected second probe on p1, got %d", len(probes2))
	}
	promoted, _ := sc.completeProbe(probes2[0], true, network.TCPHealthHealthy, now)
	if !promoted {
		t.Fatalf("expected second probe to promote p1")
	}
	staleTripped := sc.recordClientPathHealth("p1", connB, utils.PathHealthSignal{
		ActiveSessions:    1,
		HealthySessions:   1,
		DegradedSessions:  0,
		RecentEvictions:   5,
		TotalTCPEvictions: 5,
		HasWANInfo:        true,
		Throttled:         true,
	}, now.Add(100*time.Millisecond))
	if staleTripped {
		t.Fatalf("stale pre-promotion SG_PathHealth with unchanged TotalTCPEvictions must not re-trip circuit")
	}

	// 5. Client restart (client-B) while p1 is mid-probe: demotion MUST persist (no synthetic-probe bypass!),
	// out-of-order /tunnel before /channel must NOT leave circuit stuck in "probing", and stale client-A probe is ignored.
	now = now.Add(time.Second)
	sc.recordClientPathHealth("p1", connB, utils.PathHealthSignal{
		ActiveSessions:    1,
		HealthySessions:   0,
		DegradedSessions:  1,
		RecentEvictions:   6,
		TotalTCPEvictions: 11,
		HasWANInfo:        true,
		Throttled:         true,
	}, now)
	now = now.Add(21 * time.Second) // escalated backoff (20s) inside 60s stability window
	probes3, _ := sc.takeDueProbes(now)
	if len(probes3) != 1 {
		t.Fatalf("expected probe3 on p1, got %d", len(probes3))
	}
	// Disconnect client-A control while probe3 is in flight, then client-B registers /tunnel BEFORE /channel!
	sc.unregisterControl(sc.paths["p1"], connB, false)
	sB, rB, cB := newTestSmuxPair(t)
	defer cB()
	tsB := sc.addSessionWithClientID("p1", "client-B", 1, 1, 1, 2, 4, 1, rB, sB, 8)
	if tsB == nil || !tsNew.closed.Load() {
		t.Fatalf("expected out-of-order client-B tunnel to accept tsB and evict stale client-A tsNew")
	}
	_, _, _, pathStateChB, _, _, _ := sc.registerControl("p1", "client-B", 1, 1, 1, 2, connA, func() {})
	// Stale probe3 from client-A completes late -> must be ignored.
	sc.completeProbe(probes3[0], false, network.TCPHealthSevere, now.Add(time.Second))

	// Circuit MUST remain "open" (never stuck in "probing", never reset to "healthy" on restart),
	// and client-B must immediately receive SG_PathState(PathStateDemoted).
	if rep := sc.snapshot(); rep.Paths[0].CircuitState != "open" || rep.ActivePriorityTier != 2 {
		t.Fatalf("client restart during demotion must keep circuit=open on tier 2: %+v", rep)
	}
	select {
	case state := <-pathStateChB:
		if state != utils.PathStateDemoted {
			t.Fatalf("expected PathStateDemoted on pathStateChB for restarted client on demoted path, got %d", state)
		}
	default:
		t.Fatalf("expected immediate demoted path state notification for restarted client")
	}
	// After baseBackoff (10s), client-B gets a fresh probe and can promote p1 (emitting PathStatePromoted)!
	now = now.Add(11 * time.Second)
	probes4, _ := sc.takeDueProbes(now)
	if len(probes4) != 1 || probes4[0].session.id != tsB.id {
		t.Fatalf("expected fresh probe on client-B tsB after restart, got %+v", probes4)
	}
	if okProm, _ := sc.completeProbe(probes4[0], true, network.TCPHealthHealthy, now); !okProm {
		t.Fatalf("expected probe4 on client-B to promote p1")
	}
	select {
	case state := <-pathStateChB:
		if state != utils.PathStatePromoted {
			t.Fatalf("expected PathStatePromoted after successful probe, got %d", state)
		}
	default:
		t.Fatalf("expected PathStatePromoted notification after probe promotion")
	}
}

func TestAstraAndNeonRecheckInvariants(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sc := newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown:          1 * time.Millisecond,
		pathEvictionWindow:     30 * time.Second,
		circuitBaseBackoff:     10 * time.Second,
		circuitMaxBackoff:      80 * time.Second,
		circuitStabilityWindow: 60 * time.Second,
		now:                    func() time.Time { return now },
		tcpProbe:               func(net.Conn) network.TCPHealthInfo { return network.TCPHealthInfo{} },
	})
	defer sc.closeAll()

	upgrader := websocket.Upgrader{}
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer wsSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")

	conn1, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial conn1: %v", err)
	}
	defer conn1.Close()
	conn2, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial conn2: %v", err)
	}
	defer conn2.Close()

	_, stateP1, _, pathStateP1, _, _, _ := sc.registerControl("p1", "cli-1", 1, 1, 1, 4, conn1, func() {})
	sc.registerControl("p2", "cli-1", 1, 2, 1, 1, conn1, func() {})

	// 1. Healthy registerControl immediately syncs PathStateHealthy (so restarted server clears client serverDemoted).
	select {
	case st := <-pathStateP1:
		if st != utils.PathStateHealthy {
			t.Fatalf("expected initial PathStateHealthy sync, got %d", st)
		}
	default:
		t.Fatalf("expected immediate PathStateHealthy on healthy control registration")
	}

	// 2. Late-arriving /tunnel matching previously evicted clientSessionID (both severe AND closed) is rejected!
	sc.recordClientSessionEvict("p1", conn1, []uint64{50}, utils.EvictReasonClosed, now)
	sc.recordClientSessionEvict("p1", conn1, []uint64{51}, utils.EvictReasonTCPSevere, now)
	sLate1, rLate1, cLate1 := newTestSmuxPair(t)
	defer cLate1()
	if ts := sc.addSessionWithClientID("p1", "cli-1", 1, 1, 1, 4, 8, 50, rLate1, sLate1, 8); ts != nil {
		t.Fatalf("expected late tunnel for EvictReasonClosed session 50 to be rejected")
	}
	sLate2, rLate2, cLate2 := newTestSmuxPair(t)
	defer cLate2()
	if ts := sc.addSessionWithClientID("p1", "cli-1", 1, 1, 1, 4, 8, 51, rLate2, sLate2, 8); ts != nil {
		t.Fatalf("expected late tunnel for EvictReasonTCPSevere session 51 to be rejected")
	}

	// 3. markSessionFailed feeds circuit breaker (open/write failures trip circuit even without client TCP_INFO).
	for i := 0; i < 3; i++ {
		s, r, c := newTestSmuxPair(t)
		defer c()
		ts := sc.addSessionWithClientID("p1", "cli-1", 1, 1, 1, 4, 8, uint64(60+i), r, s, 8)
		sc.markSessionFailed(ts)
	}
	if rep := sc.snapshot(); rep.Paths[0].CircuitState != "open" {
		t.Fatalf("expected repeated markSessionFailed evictions to open circuit: %+v", rep.Paths[0])
	}

	// 4. Dedicated probe socket pre-reservation: when p1 has 2 busy sessions and awaits a probe socket,
	// newly added session is immediately reserved (probing=true), fallback traffic cannot steal it,
	// and snapshot ActivePriorityTier excludes reserved probing sessions.
	sBusy1, rBusy1, cBusy1 := newTestSmuxPair(t)
	defer cBusy1()
	tsBusy1 := sc.addSessionWithClientID("p1", "cli-1", 1, 1, 1, 4, 8, 70, rBusy1, sBusy1, 8)
	tsBusy1.activeStreams.Store(2)

	sP2, rP2, cP2 := newTestSmuxPair(t)
	defer cP2()
	tsP2 := sc.addSessionWithClientID("p2", "cli-1", 1, 2, 1, 1, 4, 1, rP2, sP2, 8)
	// Demote p2 later (at now+5s) so at now+11s p1 is due for probing while p2 still has a
	// schedulable (non-probing) session — matching Astra's Finding #7 exact scenario.
	sc.recordClientPathHealth("p2", conn1, utils.PathHealthSignal{
		ActiveSessions: 1, HealthySessions: 0, DegradedSessions: 1, RecentEvictions: 3, TotalTCPEvictions: 3, HasWANInfo: true,
	}, now.Add(5*time.Second))

	now = now.Add(11 * time.Second)
	// First takeDueProbes sees tsBusy1 busy -> marks p1 awaitingProbeSession & queues scale-up.
	_, scaleT := sc.takeDueProbes(now)
	if len(scaleT) == 0 {
		t.Fatalf("expected scale-up request for dedicated probe socket when p1 only has busy sessions")
	}
	// Fresh probe session arrives -> MUST be pre-reserved (probing=true) before acquireSession can steal it!
	sDed, rDed, cDed := newTestSmuxPair(t)
	defer cDed()
	tsDed := sc.addSessionWithClientID("p1", "cli-1", 1, 1, 1, 4, 8, 71, rDed, sDed, 8)
	if tsDed == nil || !tsDed.probing.Load() {
		t.Fatalf("expected newly arrived probe socket tsDed to be pre-reserved immediately")
	}
	// Remove tsBusy1 so p1's ONLY session is probing tsDed: acquireSession MUST pick tsP2
	// AND snapshot ActivePriorityTier MUST report tier 2 (not 1)!
	sc.removeSession(tsBusy1)
	acqFallback, _, acqRes := sc.acquireSession(false, nil)
	if acqRes != acquireOK || acqFallback.id != tsP2.id {
		t.Fatalf("expected acquireSession to skip probing tsDed and pick tsP2, got (%v, %v)", acqFallback, acqRes)
	}
	acqFallback.releaseStream()
	if rep := sc.snapshot(); rep.ActivePriorityTier != 2 {
		t.Fatalf("expected ActivePriorityTier=2 when p1 only has a reserved probing session, got %d", rep.ActivePriorityTier)
	}
	// takeDueProbes picks pre-reserved tsDed!
	probes, _ := sc.takeDueProbes(now)
	var p1Probe *probeTask
	for i := range probes {
		if probes[i].pathName == "p1" {
			p1Probe = &probes[i]
		}
	}
	if p1Probe == nil || p1Probe.session.id != tsDed.id {
		t.Fatalf("expected takeDueProbes to start probe on pre-reserved tsDed, got %+v", probes)
	}

	// 5. Non-timeout unregisterControl mid-probe MUST evict the probing session tsDed (no dangling watchdog!).
	evictedOnDrop := sc.unregisterControl(stateP1, conn1, false)
	if len(evictedOnDrop) != 1 || evictedOnDrop[0].id != tsDed.id || !tsDed.closed.Load() {
		t.Fatalf("expected non-timeout unregisterControl to evict probing session tsDed, got %+v", evictedOnDrop)
	}

	// 6. Reconnect same-epoch control, promote p1 via fresh probe, then test post-promotion single eviction
	// with high pre-promotion RecentEvictions: MUST NOT re-trip circuit!
	sc.registerControl("p1", "cli-1", 1, 1, 1, 4, conn2, func() {})
	sFresh, rFresh, cFresh := newTestSmuxPair(t)
	defer cFresh()
	tsFresh := sc.addSessionWithClientID("p1", "cli-1", 1, 1, 1, 4, 8, 72, rFresh, sFresh, 8)
	// Seed pre-promotion clientHealth TotalTCPEvictions=10.
	sc.recordClientPathHealth("p1", conn2, utils.PathHealthSignal{
		ActiveSessions: 1, HealthySessions: 1, DegradedSessions: 0, RecentEvictions: 10, TotalTCPEvictions: 10, HasWANInfo: true,
	}, now)
	now = now.Add(11 * time.Second)
	probesNext, _ := sc.takeDueProbes(now)
	var promTask *probeTask
	for i := range probesNext {
		if probesNext[i].pathName == "p1" {
			promTask = &probesNext[i]
		}
	}
	if promTask == nil || promTask.session.id != tsFresh.id {
		t.Fatalf("expected probe on tsFresh, got %+v", probesNext)
	}
	if okProm, _ := sc.completeProbe(*promTask, true, network.TCPHealthHealthy, now); !okProm {
		t.Fatalf("expected probe on tsFresh to promote p1")
	}
	// Single stray eviction right after promotion: TotalTCPEvictions 10 -> 11 (+1), while RecentEvictions still says 11!
	reTripped := sc.recordClientPathHealth("p1", conn2, utils.PathHealthSignal{
		ActiveSessions: 3, HealthySessions: 2, DegradedSessions: 1, RecentEvictions: 11, TotalTCPEvictions: 11, HasWANInfo: true,
	}, now.Add(100*time.Millisecond))
	if reTripped {
		t.Fatalf("single post-promotion eviction (+1 above promotedClientEvictions) must not trigger evictionStorm from stale RecentEvictions=11")
	}
	_ = tsP2
}

func TestProbeReservesIdleSessionMaxPoolSparesActiveHealthyAndLastResortScaleUp(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	sc := newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown:      1 * time.Millisecond,
		pathEvictionWindow: 30 * time.Second,
		circuitBaseBackoff: 5 * time.Second,
		now:                func() time.Time { return now },
		tcpProbe:           func(net.Conn) network.TCPHealthInfo { return network.TCPHealthInfo{} },
	})
	defer sc.closeAll()

	reqP1 := registerTestPath(sc, "solo", 1, 1, 2)
	sc.setPathMaxPool("solo", 3)

	s0, r0, c0 := newTestSmuxPair(t)
	defer c0()
	s1, r1, c1 := newTestSmuxPair(t)
	defer c1()
	ts0 := sc.addSessionWithClientID("solo", "test-client", 1, 1, 1, 2, 3, 1, r0, s0, 2)
	ts1 := sc.addSessionWithClientID("solo", "test-client", 1, 1, 1, 2, 3, 2, r1, s1, 2)

	// 1. Duplicate client eviction IDs are idempotent (cannot double-trip circuit on retries).
	sc.recordClientSessionEvict("solo", nil, []uint64{999}, utils.EvictReasonTCPSevere, now)
	sc.recordClientSessionEvict("solo", nil, []uint64{999}, utils.EvictReasonTCPSevere, now)
	sc.recordClientSessionEvict("solo", nil, []uint64{999}, utils.EvictReasonTCPSevere, now)
	if rep := sc.snapshot(); rep.Paths[0].CircuitState != "healthy" {
		t.Fatalf("duplicate retried eviction ID 999 must not trip circuit: %+v", rep.Paths[0])
	}

	// 2. At maxPool (3), if ALL sessions are healthy and active, excess incoming session is rejected instead of killing live traffic.
	s2, r2, c2 := newTestSmuxPair(t)
	defer c2()
	ts2 := sc.addSessionWithClientID("solo", "test-client", 1, 1, 1, 2, 3, 3, r2, s2, 2)
	ts0.activeStreams.Store(1)
	ts1.activeStreams.Store(1)
	ts2.activeStreams.Store(1)

	sOver, rOver, cOver := newTestSmuxPair(t)
	defer cOver()
	if got := sc.addSessionWithClientID("solo", "test-client", 1, 1, 1, 2, 3, 4, rOver, sOver, 2); got != nil {
		t.Fatalf("expected excess session at maxPool to be rejected when all existing sessions are healthy+active")
	}
	if ts0.closed.Load() || ts1.closed.Load() || ts2.closed.Load() {
		t.Fatalf("healthy active sessions must not be evicted at maxPool cap")
	}

	// 3. Saturated, entirely unhealthy single path requests last-resort scale-up when below maxPool.
	ts2.closed.Store(true)
	sc.removeSession(ts2)
	ts0.activeStreams.Store(2)
	ts1.activeStreams.Store(2)
	ts0.cooldownUntilNs.Store(now.Add(time.Minute).UnixNano())
	ts1.cooldownUntilNs.Store(now.Add(time.Minute).UnixNano())
	got, scaleTargets, res := sc.acquireSession(false, nil)
	if res != acquireSaturated || got != nil || len(scaleTargets) != 1 || scaleTargets[0] != reqP1 {
		t.Fatalf("expected last-resort scale-up on saturated unhealthy single path, got (%v, targets=%d, res=%v)", got, len(scaleTargets), res)
	}

	// 4. Synthetic probe never picks a session carrying active user streams; reserves idle session exclusively.
	sc.recordClientPathHealth("solo", nil, utils.PathHealthSignal{
		ActiveSessions: 2, HealthySessions: 0, DegradedSessions: 2, RecentEvictions: 3, TotalTCPEvictions: 3, HasWANInfo: true,
	}, now)
	now = now.Add(6 * time.Second)
	// Both ts0 and ts1 have activeStreams==2 -> takeDueProbes must defer and request an idle probe socket instead.
	probes, probeScales := sc.takeDueProbes(now)
	if len(probes) != 0 || len(probeScales) != 1 {
		t.Fatalf("expected takeDueProbes to defer when all sessions are active and request scale-up, got probes=%d scales=%d", len(probes), len(probeScales))
	}
	// Make ts1 idle -> takeDueProbes reserves ts1; acquireSession & decay skip it; failed probe closes ts1 but spares active ts0!
	ts1.activeStreams.Store(0)
	ts0.activeStreams.Store(1)
	probes, _ = sc.takeDueProbes(now)
	if len(probes) != 1 || probes[0].session.id != ts1.id || !ts1.probing.Load() {
		t.Fatalf("expected idle ts1 reserved for probing, got %+v", probes)
	}
	// acquireSession must NOT hand out probing session ts1!
	acq, _, acqRes := sc.acquireSession(false, nil)
	if acqRes != acquireOK || acq.id != ts0.id {
		t.Fatalf("acquireSession must skip probing session ts1 and use ts0, got %v (%v)", acq, acqRes)
	}
	acq.releaseStream()
	// Failed probe closes idle ts1 but NEVER touches active ts0!
	sc.completeProbe(probes[0], false, network.TCPHealthSevere, now)
	if !ts1.closed.Load() || ts0.closed.Load() {
		t.Fatalf("expected failed probe to close idle ts1 while sparing active ts0 (ts1=%v ts0=%v)", ts1.closed.Load(), ts0.closed.Load())
	}
}

type blockedWriteConn struct {
	net.Conn
	blockCh chan struct{}
	once    sync.Once
}

func (b *blockedWriteConn) Write(p []byte) (int, error) {
	<-b.blockCh
	return 0, net.ErrClosed
}

func (b *blockedWriteConn) Close() error {
	b.once.Do(func() { close(b.blockCh) })
	return b.Conn.Close()
}

func (b *blockedWriteConn) SetDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) {
		b.once.Do(func() { close(b.blockCh) })
	}
	return b.Conn.SetDeadline(t)
}

func TestExecuteSyntheticProbeEndToEndTimeoutWithBlockedSmuxWriter(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := NewWSMuxServer(ctx, &WsMuxConfig{
		BindAddr:           "127.0.0.1:0",
		Token:              "probe-timeout-token",
		CircuitBaseBackoff: 50 * time.Millisecond,
		ProbeTimeout:       150 * time.Millisecond,
		ProbePayloadBytes:  16 * 1024,
	}, func() *logrus.Logger {
		l := logrus.New()
		l.SetOutput(io.Discard)
		return l
	}())
	defer srv.scheduler.closeAll()

	registerTestPath(srv.scheduler, "wedged", 1, 1, 1)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	bw := &blockedWriteConn{Conn: c1, blockCh: make(chan struct{})}
	smuxCfg := smux.DefaultConfig()
	smuxCfg.KeepAliveDisabled = true
	cliSess, err := smux.Client(bw, smuxCfg)
	if err != nil {
		t.Fatalf("smux.Client: %v", err)
	}
	defer cliSess.Close()

	ts := srv.scheduler.addSession("wedged", "test-client", 1, 1, 1, 1, bw, cliSess, 8)
	srv.scheduler.recordClientPathHealth("wedged", nil, utils.PathHealthSignal{
		ActiveSessions: 1, HealthySessions: 0, DegradedSessions: 1, RecentEvictions: 3, TotalTCPEvictions: 3, HasWANInfo: true,
	}, time.Now())

	probes, _ := srv.scheduler.takeDueProbes(time.Now().Add(time.Second))
	if len(probes) != 1 || probes[0].session.id != ts.id {
		t.Fatalf("expected 1 due probe on wedged session, got %+v", probes)
	}

	// Despite blocked underlying writer (where smux v1.5.27 OpenStream/Close normally
	// hang for 30s!), executeSyntheticProbe MUST finish promptly within ProbeTimeout.
	start := time.Now()
	srv.executeSyntheticProbe(probes[0])
	elapsed := time.Since(start)
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("executeSyntheticProbe hung past ProbeTimeout (150ms): elapsed=%s", elapsed)
	}
	if rep := srv.scheduler.snapshot(); rep.Paths[0].CircuitState != "open" || rep.Paths[0].ProbeFailures != 1 {
		t.Fatalf("expected circuit back to open with 1 probe failure after blocked-writer timeout: %+v", rep.Paths[0])
	}
}
