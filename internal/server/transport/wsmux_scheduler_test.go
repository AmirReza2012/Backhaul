package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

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

func TestClassifyTCPHealth(t *testing.T) {
	tests := []struct {
		name string
		info tcpHealthInfo
		want tcpHealthLevel
	}{
		{
			name: "unsupported platform is healthy",
			info: tcpHealthInfo{Supported: false},
			want: tcpHealthHealthy,
		},
		{
			name: "non-established socket is severe",
			info: tcpHealthInfo{Supported: true, Established: false},
			want: tcpHealthSevere,
		},
		{
			name: "normal idle socket",
			info: tcpHealthInfo{Supported: true, Established: true, RTO: 200 * time.Millisecond, RTT: 40 * time.Millisecond, SndCwnd: 10},
			want: tcpHealthHealthy,
		},
		{
			name: "healthy high-latency WAN link",
			info: tcpHealthInfo{Supported: true, Established: true, RTO: 3 * time.Second, RTT: 900 * time.Millisecond, SndCwnd: 10, Unacked: 4},
			want: tcpHealthHealthy,
		},
		{
			name: "active single RTO backoff is degraded",
			info: tcpHealthInfo{Supported: true, Established: true, RTO: 1200 * time.Millisecond, SndCwnd: 10, Unacked: 2, Backoff: 1},
			want: tcpHealthDegraded,
		},
		{
			name: "high RTO with active retransmissions is degraded",
			info: tcpHealthInfo{Supported: true, Established: true, RTO: 2800 * time.Millisecond, SndCwnd: 8, Unacked: 2, Retrans: 1},
			want: tcpHealthDegraded,
		},
		{
			name: "idle shaped flow with collapsed cwnd and multi-second RTO is degraded",
			info: tcpHealthInfo{Supported: true, Established: true, RTO: 3200 * time.Millisecond, RTT: 1400 * time.Millisecond, SndCwnd: 2, Unacked: 0},
			want: tcpHealthDegraded,
		},
		{
			name: "deep RTO backoff is severe",
			info: tcpHealthInfo{Supported: true, Established: true, RTO: 6 * time.Second, SndCwnd: 2, Unacked: 1, Backoff: 3},
			want: tcpHealthSevere,
		},
		{
			name: "consecutive RTO retransmits is severe",
			info: tcpHealthInfo{Supported: true, Established: true, RTO: 4 * time.Second, SndCwnd: 4, Unacked: 1, Retransmits: 3},
			want: tcpHealthSevere,
		},
		{
			name: "high RTO collapsed cwnd with active loss is severe",
			info: tcpHealthInfo{Supported: true, Established: true, RTO: 4500 * time.Millisecond, SndCwnd: 3, Unacked: 2, Lost: 1},
			want: tcpHealthSevere,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyTCPHealth(tc.info); got != tc.want {
				t.Fatalf("classifyTCPHealth(%+v) = %v, want %v", tc.info, got, tc.want)
			}
		})
	}
}

func TestProbeTCPHealthLiveTCPAndTLS(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("TCP_INFO probe is Linux-specific")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	clientConn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer clientConn.Close()
	serverConn := <-accepted
	defer serverConn.Close()

	rawInfo := probeTCPHealth(serverConn)
	if !rawInfo.Supported || !rawInfo.Established {
		t.Fatalf("expected supported established TCP_INFO on raw *net.TCPConn, got %+v", rawInfo)
	}
	if level := classifyTCPHealth(rawInfo); level != tcpHealthHealthy {
		t.Fatalf("expected loopback TCP socket to classify healthy, got %v (%+v)", level, rawInfo)
	}

	// Verify *tls.Conn unwrapping (wssmux path).
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	tlsCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}

	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer tlsLn.Close()

	tlsAccepted := make(chan net.Conn, 1)
	go func() {
		c, err := tlsLn.Accept()
		if err != nil {
			return
		}
		if tc, ok := c.(*tls.Conn); ok {
			_ = tc.Handshake()
		}
		tlsAccepted <- c
	}()

	tlsClient, err := tls.Dial("tcp", tlsLn.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer tlsClient.Close()
	tlsServer := <-tlsAccepted
	defer tlsServer.Close()

	tlsInfo := probeTCPHealth(tlsServer)
	if !tlsInfo.Supported || !tlsInfo.Established {
		t.Fatalf("expected supported established TCP_INFO through *tls.Conn, got %+v", tlsInfo)
	}
	if level := classifyTCPHealth(tlsInfo); level != tcpHealthHealthy {
		t.Fatalf("expected loopback TLS socket to classify healthy, got %v (%+v)", level, tlsInfo)
	}
}

func TestAcquireSessionRoundRobinAvoidsBlackholeMagnet(t *testing.T) {
	sc := newPathSchedulerWithOptions(schedulerOptions{
		tcpProbe: func(net.Conn) tcpHealthInfo { return tcpHealthInfo{} },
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
		tcpProbe:      func(net.Conn) tcpHealthInfo { return tcpHealthInfo{} },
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
		probeMap = make(map[net.Conn]tcpHealthInfo)
	)
	sc := newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown:        1 * time.Millisecond,
		stallCooldown:        200 * time.Millisecond,
		maxStallsBeforeEvict: 2,
		tcpProbe: func(c net.Conn) tcpHealthInfo {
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
	probeMap[r1] = tcpHealthInfo{Supported: true, Established: true, RTO: 3500 * time.Millisecond, SndCwnd: 2}
	mu.Unlock()

	rCorrob := sc.recordSessionStall(ts1, after.Add(2*time.Second), after.Add(2*time.Second).UnixNano())
	if !rCorrob.evicted || rCorrob.strikes != 1 || !ts1.closed.Load() {
		t.Fatalf("expected TCP_INFO-corroborated stall to evict immediately, got %+v", rCorrob)
	}
	if len(rCorrob.scaleTargets) == 0 {
		t.Fatalf("expected scale-up request when evicting the last session on a path")
	}
}

func TestProbeSessionsHealthEvictionPolicy(t *testing.T) {
	var (
		mu       sync.Mutex
		probeMap = make(map[net.Conn]tcpHealthInfo)
	)
	sc := newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown:         1 * time.Millisecond,
		tcpDegradedEvictTicks: 3,
		tcpProbe: func(c net.Conn) tcpHealthInfo {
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

	healthyInfo := tcpHealthInfo{Supported: true, Established: true, RTO: 250 * time.Millisecond, SndCwnd: 10}
	degradedInfo := tcpHealthInfo{Supported: true, Established: true, RTO: 3200 * time.Millisecond, SndCwnd: 2}
	severeInfo := tcpHealthInfo{Supported: true, Established: true, RTO: 5 * time.Second, SndCwnd: 2, Unacked: 2, Backoff: 3}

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
}
