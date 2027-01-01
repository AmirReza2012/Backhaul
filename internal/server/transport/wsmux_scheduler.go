package transport

import (
	"context"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/musix/backhaul/internal/utils"
	"github.com/musix/backhaul/internal/utils/network"
	"github.com/musix/backhaul/internal/web"
	"github.com/xtaci/smux"
)

type acquireResult int

const (
	acquireOK acquireResult = iota
	acquireNoPath
	acquireSaturated
)

type trackedSession struct {
	id                uint64
	clientSessionID   uint64
	pathName          string
	clientID          string
	epoch             uint64
	rawConn           net.Conn
	session           *smux.Session
	activeStreams     atomic.Int32
	lastIdleNs        atomic.Int64
	maxStreams        int32
	closed            atomic.Bool
	probing           atomic.Bool
	probeGen          uint64 // guarded by pathScheduler.mu
	healthMu          sync.Mutex
	stallOpActive     atomic.Int32
	consecutiveStalls atomic.Int32
	cooldownUntilNs   atomic.Int64
	lastProgressNs    atomic.Int64
	lastSuspectNs     atomic.Int64
	lastStallNs       atomic.Int64
	suspectStreams    atomic.Int32
	tcpDegraded       atomic.Bool
	tcpDegradedTicks  atomic.Int32
	lastTCPInfo       atomic.Pointer[network.TCPHealthInfo]
}

func (ts *trackedSession) forceClose() {
	ts.closed.Store(true)
	utils.ForceClose(ts.rawConn, ts.session)
}

func (ts *trackedSession) releaseStream() {
	if ts.activeStreams.Add(-1) == 0 {
		ts.lastIdleNs.Store(time.Now().UnixNano())
	}
}

func (ts *trackedSession) markSuspect(nowNs int64) {
	for {
		cur := ts.lastSuspectNs.Load()
		if cur >= nowNs {
			break
		}
		if ts.lastSuspectNs.CompareAndSwap(cur, nowNs) {
			break
		}
	}
	ts.suspectStreams.Add(1)
}

// hasActiveSuspect reports whether the session has an in-flight suspect stream
// that has not been superseded by remote progress on any stream of the session.
func (ts *trackedSession) hasActiveSuspect() bool {
	if ts.suspectStreams.Load() <= 0 {
		return false
	}
	lastProg := ts.lastProgressNs.Load()
	if lastProg == 0 {
		return true
	}
	return lastProg < ts.lastSuspectNs.Load()
}

func (ts *trackedSession) isPenalized(nowNs int64) bool {
	return ts.cooldownUntilNs.Load() > nowNs ||
		ts.hasActiveSuspect() ||
		ts.tcpDegraded.Load()
}

func (ts *trackedSession) recordRemoteProgress(nowNs int64) {
	for {
		cur := ts.lastProgressNs.Load()
		if cur >= nowNs {
			break
		}
		if ts.lastProgressNs.CompareAndSwap(cur, nowNs) {
			break
		}
	}
	// Fast lock-free path when no stall penalty is active or concurrently updating.
	if ts.consecutiveStalls.Load() == 0 && ts.cooldownUntilNs.Load() == 0 && ts.stallOpActive.Load() == 0 {
		return
	}
	ts.healthMu.Lock()
	ts.consecutiveStalls.Store(0)
	ts.cooldownUntilNs.Store(0)
	ts.lastStallNs.Store(0)
	ts.healthMu.Unlock()
}

type serverPathState struct {
	name                  string
	priority              int
	weight                int
	basePool              int
	maxPool               int
	clientID              string
	epoch                 uint64
	controlConn           *websocket.Conn
	controlCancel         context.CancelFunc
	reqNewConnChan        chan struct{}
	pathStateChan         chan byte
	controlUp             bool
	lastHeartbeat         time.Time
	lastRTTMs             float64
	ewmaRTTMs             float64
	hasRTT                bool
	lastScaleReq          time.Time
	sessions              []*trackedSession
	sessionRR             uint64
	circuit               pathCircuit
	awaitingProbeSession  bool
	hasClientHealth       bool
	clientHealth          utils.PathHealthSignal
	evictedClientSessions map[uint64]struct{}
	seenClientEvicts      map[uint64]struct{}
	totalStreams          atomic.Uint64
	openErrors            atomic.Uint64
	heartbeatErrors       atomic.Uint64
	stalledStreams        atomic.Uint64
	stallEvictions        atomic.Uint64
	tcpEvictions          atomic.Uint64
}

type probeTask struct {
	pathName string
	clientID string
	epoch    uint64
	gen      uint64
	session  *trackedSession
}

type schedulerOptions struct {
	scaleCooldown          time.Duration
	stallCooldown          time.Duration
	maxStallsBeforeEvict   int
	tcpDegradedEvictTicks  int
	pathEvictionWindow     time.Duration
	circuitBaseBackoff     time.Duration
	circuitMaxBackoff      time.Duration
	circuitStabilityWindow time.Duration
	now                    func() time.Time
	tcpProbe               func(net.Conn) network.TCPHealthInfo
	onChange               func()
}

type pathScheduler struct {
	mu                    sync.Mutex
	closed                bool
	paths                 map[string]*serverPathState
	nextSessionID         uint64
	rrCounter             uint64
	scaleCooldown         time.Duration
	stallCooldown         time.Duration
	maxStallsBeforeEvict  int32
	tcpDegradedEvictTicks int32
	circuitCfg            pathCircuitConfig
	nowFn                 func() time.Time
	tcpProbe              func(net.Conn) network.TCPHealthInfo
	capacityCh            chan struct{}
	probeReadyCh          chan struct{}
	onChange              func()
}

func newPathScheduler(scaleCooldown time.Duration, onChange func()) *pathScheduler {
	return newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown: scaleCooldown,
		onChange:      onChange,
	})
}

func newPathSchedulerWithOptions(opts schedulerOptions) *pathScheduler {
	if opts.scaleCooldown <= 0 {
		opts.scaleCooldown = 250 * time.Millisecond
	}
	if opts.stallCooldown <= 0 {
		opts.stallCooldown = 5 * time.Second
	}
	if opts.maxStallsBeforeEvict <= 0 {
		opts.maxStallsBeforeEvict = 2
	}
	if opts.tcpDegradedEvictTicks <= 0 {
		opts.tcpDegradedEvictTicks = 3
	}
	if opts.tcpProbe == nil {
		opts.tcpProbe = network.ProbeTCPHealth
	}
	if opts.now == nil {
		opts.now = time.Now
	}
	circuitCfg := normalizePathCircuitConfig(pathCircuitConfig{
		evictionWindow:  opts.pathEvictionWindow,
		baseBackoff:     opts.circuitBaseBackoff,
		maxBackoff:      opts.circuitMaxBackoff,
		stabilityWindow: opts.circuitStabilityWindow,
	})
	return &pathScheduler{
		paths:                 make(map[string]*serverPathState),
		scaleCooldown:         opts.scaleCooldown,
		stallCooldown:         opts.stallCooldown,
		maxStallsBeforeEvict:  int32(opts.maxStallsBeforeEvict),
		tcpDegradedEvictTicks: int32(opts.tcpDegradedEvictTicks),
		circuitCfg:            circuitCfg,
		nowFn:                 opts.now,
		tcpProbe:              opts.tcpProbe,
		capacityCh:            make(chan struct{}, 1),
		probeReadyCh:          make(chan struct{}, 1),
		onChange:              opts.onChange,
	}
}

func (sc *pathScheduler) probeReadyNotify() <-chan struct{} {
	return sc.probeReadyCh
}

func (sc *pathScheduler) notifyProbeReady() {
	select {
	case sc.probeReadyCh <- struct{}{}:
	default:
	}
}

func (sc *pathScheduler) isPathDemoted(name string) bool {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if p, ok := sc.paths[name]; ok {
		return p.circuit.isDemoted()
	}
	return false
}

func (sc *pathScheduler) now() time.Time {
	return sc.nowFn()
}

func defaultServerMaxPool(basePool int) int {
	if basePool < 1 {
		basePool = 1
	}
	mp := basePool * 4
	if mp < 32 {
		mp = 32
	}
	return mp
}

func (sc *pathScheduler) capacityNotify() <-chan struct{} {
	return sc.capacityCh
}

func (sc *pathScheduler) notifyCapacity() {
	select {
	case sc.capacityCh <- struct{}{}:
	default:
	}
}

func (sc *pathScheduler) fireOnChange() {
	if sc.onChange != nil {
		sc.onChange()
	}
}

func (sc *pathScheduler) getOrCreateLocked(name string, priority, weight, basePool int) *serverPathState {
	if name == "" {
		name = "default"
	}
	if priority <= 0 {
		priority = 1
	}
	if weight <= 0 {
		weight = 1
	}
	if basePool <= 0 {
		basePool = 1
	}
	p, ok := sc.paths[name]
	if !ok {
		p = &serverPathState{
			name:     name,
			priority: priority,
			weight:   weight,
			basePool: basePool,
			maxPool:  defaultServerMaxPool(basePool),
			circuit:  newPathCircuit(sc.circuitCfg),
		}
		sc.paths[name] = p
	}
	return p
}

// notifyPathStateLocked delivers the latest path state byte (non-blocking,
// replacing any older unread state) to the active control loop if connected.
func notifyPathStateLocked(p *serverPathState, state byte) {
	if !p.controlUp || p.pathStateChan == nil {
		return
	}
	select {
	case <-p.pathStateChan:
	default:
	}
	select {
	case p.pathStateChan <- state:
	default:
	}
}

// evictProbingSessionsLocked removes and returns any sessions currently
// reserved for synthetic probing (guaranteed idle). Closing them on abort
// immediately unblocks any running executeSyntheticProbe and eliminates
// dangling probeCtx watchdogs.
func evictProbingSessionsLocked(p *serverPathState) (evicted []*trackedSession) {
	if len(p.sessions) == 0 {
		return nil
	}
	kept := p.sessions[:0]
	for _, ts := range p.sessions {
		if ts.probing.Load() {
			ts.closed.Store(true)
			evicted = append(evicted, ts)
			continue
		}
		kept = append(kept, ts)
	}
	p.sessions = kept
	return evicted
}

// applyPathIdentityLocked centralizes clientID/epoch transitions across both
// control and tunnel registration so an out-of-order /tunnel dial while
// controlUp==false can never overwrite identity without invalidating in-flight
// probes and evicting incompatible sessions.
func (sc *pathScheduler) applyPathIdentityLocked(p *serverPathState, clientID string, epoch uint64, now time.Time) (staleSessions []*trackedSession) {
	clientChanged := clientID != "" && p.clientID != "" && p.clientID != clientID
	epochChanged := epoch > 0 && p.epoch > 0 && epoch != p.epoch

	if clientChanged || epochChanged {
		kept := p.sessions[:0]
		for _, ts := range p.sessions {
			matchesClient := clientID == "" || ts.clientID == clientID
			matchesEpoch := epoch == 0 || ts.epoch == epoch
			if !matchesClient || !matchesEpoch || ts.probing.Load() {
				ts.closed.Store(true)
				staleSessions = append(staleSessions, ts)
			} else {
				kept = append(kept, ts)
			}
		}
		p.sessions = kept
		p.evictedClientSessions = nil
		p.seenClientEvicts = nil
		p.awaitingProbeSession = false
	}

	if clientChanged {
		// Preserve any existing demotion across client process restarts so a
		// broken WAN path must still pass a synthetic data probe before
		// reclaiming priority traffic.
		p.circuit.onClientChanged(now)
		p.hasClientHealth = false
		p.clientHealth = utils.PathHealthSignal{}
	} else if epochChanged {
		// Same client process reconnected /channel: preserve open circuit state
		// and invalidate any in-flight probe from the superseded epoch.
		p.circuit.abortProbe(now)
	}

	if clientID != "" {
		p.clientID = clientID
	}
	if epoch > 0 {
		p.epoch = epoch
	}
	return staleSessions
}

// registerControl attaches a new /channel WebSocket connection to a path.
// Returns accepted=false if the scheduler is closed or the incoming epoch is
// older than an active control connection for the same clientID.
// Any superseded control connection or stale sessions from a prior clientID or
// epoch are returned for the caller to close outside the scheduler lock.
func (sc *pathScheduler) registerControl(
	name, clientID string,
	epoch uint64,
	priority, weight, basePool int,
	conn *websocket.Conn,
	cancel context.CancelFunc,
) (
	accepted bool,
	state *serverPathState,
	reqCh chan struct{},
	pathStateCh chan byte,
	oldConn *websocket.Conn,
	oldCancel context.CancelFunc,
	staleSessions []*trackedSession,
) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	if sc.closed {
		return false, nil, nil, nil, nil, nil, nil
	}

	p := sc.getOrCreateLocked(name, priority, weight, basePool)

	// Reject strictly older epochs from the same client process.
	if clientID != "" && p.clientID == clientID && epoch > 0 && p.epoch > 0 && epoch < p.epoch {
		return false, nil, nil, nil, nil, nil, nil
	}

	oldConn = p.controlConn
	oldCancel = p.controlCancel

	staleSessions = sc.applyPathIdentityLocked(p, clientID, epoch, sc.now())

	if priority > 0 {
		p.priority = priority
	}
	if weight > 0 {
		p.weight = weight
	}
	if basePool > 0 {
		p.basePool = basePool
		if p.maxPool < basePool {
			p.maxPool = defaultServerMaxPool(basePool)
		}
	}

	reqCh = make(chan struct{}, 64)
	pathStateCh = make(chan byte, 1)
	p.controlConn = conn
	p.controlCancel = cancel
	p.reqNewConnChan = reqCh
	p.pathStateChan = pathStateCh
	p.controlUp = true

	// Synchronize authoritative path state (both healthy and demoted) on every
	// control registration so server restarts or dropped promotion frames never
	// leave the client permanently latched in serverDemoted.
	if p.circuit.isDemoted() {
		notifyPathStateLocked(p, utils.PathStateDemoted)
	} else {
		notifyPathStateLocked(p, utils.PathStateHealthy)
	}

	sc.notifyCapacity()
	return true, p, reqCh, pathStateCh, oldConn, oldCancel, staleSessions
}

func (sc *pathScheduler) unregisterControl(state *serverPathState, conn *websocket.Conn, evictSessions bool) []*trackedSession {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	if state.controlConn != conn {
		return nil
	}
	state.controlConn = nil
	state.controlCancel = nil
	state.reqNewConnChan = nil
	state.pathStateChan = nil
	state.controlUp = false
	state.awaitingProbeSession = false
	state.circuit.abortProbe(sc.now())

	if evictSessions {
		evicted := state.sessions
		state.sessions = nil
		for _, ts := range evicted {
			ts.closed.Store(true)
		}
		return evicted
	}
	// On non-timeout disconnects, keep normal user sessions alive, but always
	// evict any idle session reserved for an aborted synthetic probe so its
	// probeCtx watchdog can never later kill a reassigned user stream.
	return evictProbingSessionsLocked(state)
}

func (sc *pathScheduler) recordHeartbeat(state *serverPathState, sentUnixNano int64) {
	now := time.Now()
	sc.mu.Lock()
	defer sc.mu.Unlock()

	state.lastHeartbeat = now
	if sentUnixNano > 0 {
		rtt := now.Sub(time.Unix(0, sentUnixNano))
		if rtt < 0 {
			rtt = 0
		}
		rttMs := float64(rtt.Microseconds()) / 1000.0
		state.lastRTTMs = rttMs
		if !state.hasRTT {
			state.ewmaRTTMs = rttMs
			state.hasRTT = true
		} else {
			state.ewmaRTTMs = 0.75*state.ewmaRTTMs + 0.25*rttMs
		}
	}
}

func (sc *pathScheduler) setPathMaxPool(name string, maxPool int) {
	if maxPool <= 0 {
		return
	}
	sc.mu.Lock()
	if p, ok := sc.paths[name]; ok {
		if maxPool < p.basePool {
			maxPool = p.basePool
		}
		p.maxPool = maxPool
	}
	sc.mu.Unlock()
}

// selectCapVictimLocked picks a safe session to evict when a path is at maxPool.
// Only penalized or idle sessions (and never an active probe session) are eligible;
// returns -1 if every existing session is healthy and carrying live user streams.
func (sc *pathScheduler) selectCapVictimLocked(p *serverPathState, nowNs int64) int {
	if len(p.sessions) == 0 {
		return -1
	}
	type victimScore struct {
		penalized   int
		strikes     int32
		tcpDegraded int
		inCooldown  int
		idle        int
		id          uint64
	}
	worse := func(a, b victimScore) bool {
		if a.penalized != b.penalized {
			return a.penalized > b.penalized
		}
		if a.strikes != b.strikes {
			return a.strikes > b.strikes
		}
		if a.tcpDegraded != b.tcpDegraded {
			return a.tcpDegraded > b.tcpDegraded
		}
		if a.inCooldown != b.inCooldown {
			return a.inCooldown > b.inCooldown
		}
		if a.idle != b.idle {
			return a.idle > b.idle
		}
		return a.id < b.id // oldest session first
	}

	bestIdx := -1
	var bestScore victimScore
	for i, ts := range p.sessions {
		if ts.probing.Load() {
			continue
		}
		penalized := ts.isPenalized(nowNs)
		active := ts.activeStreams.Load()
		if !penalized && active > 0 {
			continue
		}
		score := victimScore{
			strikes: ts.consecutiveStalls.Load(),
			id:      ts.id,
		}
		if penalized {
			score.penalized = 1
		}
		if ts.tcpDegraded.Load() {
			score.tcpDegraded = 1
		}
		if ts.cooldownUntilNs.Load() > nowNs {
			score.inCooldown = 1
		}
		if active == 0 {
			score.idle = 1
		}
		if bestIdx == -1 || worse(score, bestScore) {
			bestIdx = i
			bestScore = score
		}
	}
	return bestIdx
}

func (sc *pathScheduler) addSession(
	name, clientID string,
	epoch uint64,
	priority, weight, basePool int,
	rawConn net.Conn,
	sess *smux.Session,
	maxStreams int,
) *trackedSession {
	return sc.addSessionWithClientID(name, clientID, epoch, priority, weight, basePool, 0, 0, rawConn, sess, maxStreams)
}

func (sc *pathScheduler) addSessionWithClientID(
	name, clientID string,
	epoch uint64,
	priority, weight, basePool, maxPool int,
	clientSessionID uint64,
	rawConn net.Conn,
	sess *smux.Session,
	maxStreams int,
) *trackedSession {
	if maxStreams < 1 {
		maxStreams = 1
	}

	now := sc.now()
	nowNs := now.UnixNano()
	var capVictims []*trackedSession

	sc.mu.Lock()
	if sc.closed {
		sc.mu.Unlock()
		utils.ForceClose(rawConn, sess)
		return nil
	}

	p := sc.getOrCreateLocked(name, priority, weight, basePool)

	// Reject stale sessions from an older client process or older epoch.
	if clientID != "" && p.clientID != "" && p.clientID != clientID && p.controlUp {
		sc.mu.Unlock()
		utils.ForceClose(rawConn, sess)
		return nil
	}
	if clientID != "" && p.clientID == clientID && epoch > 0 && p.epoch > 0 && epoch < p.epoch {
		sc.mu.Unlock()
		utils.ForceClose(rawConn, sess)
		return nil
	}
	if epoch > 0 && p.epoch > 0 && epoch != p.epoch && p.controlUp {
		sc.mu.Unlock()
		utils.ForceClose(rawConn, sess)
		return nil
	}

	if !p.controlUp {
		stale := sc.applyPathIdentityLocked(p, clientID, epoch, now)
		capVictims = append(capVictims, stale...)
		if priority > 0 {
			p.priority = priority
		}
		if weight > 0 {
			p.weight = weight
		}
		if basePool > 0 {
			p.basePool = basePool
		}
	}
	if maxPool > 0 {
		if maxPool < p.basePool {
			maxPool = p.basePool
		}
		p.maxPool = maxPool
	}
	if p.maxPool <= 0 {
		p.maxPool = defaultServerMaxPool(p.basePool)
	}

	// Reject late-arriving tunnel registrations that the client already
	// reported evicted/closed over /channel in this epoch.
	if clientSessionID > 0 && p.evictedClientSessions != nil {
		if _, evicted := p.evictedClientSessions[clientSessionID]; evicted {
			sc.mu.Unlock()
			for _, victim := range capVictims {
				go victim.forceClose()
			}
			utils.ForceClose(rawConn, sess)
			return nil
		}
	}

	sc.pruneClosedLocked()
	for len(p.sessions) >= p.maxPool {
		idx := sc.selectCapVictimLocked(p, nowNs)
		if idx < 0 {
			// Every existing session at maxPool is healthy and carrying live
			// user streams (or probing): reject this excess replacement instead
			// of terminating active healthy streams.
			sc.mu.Unlock()
			for _, victim := range capVictims {
				go victim.forceClose()
			}
			utils.ForceClose(rawConn, sess)
			return nil
		}
		victim := p.sessions[idx]
		victim.closed.Store(true)
		p.sessions = append(p.sessions[:idx], p.sessions[idx+1:]...)
		capVictims = append(capVictims, victim)
	}

	sc.nextSessionID++
	ts := &trackedSession{
		id:              sc.nextSessionID,
		clientSessionID: clientSessionID,
		pathName:        p.name,
		clientID:        clientID,
		epoch:           epoch,
		rawConn:         rawConn,
		session:         sess,
		maxStreams:      int32(maxStreams),
	}
	ts.lastIdleNs.Store(nowNs)

	// If a demoted path was waiting for a dedicated idle probe socket, reserve
	// this brand-new session immediately under sc.mu so fallback user traffic
	// cannot steal it before the probe loop wakes up.
	wakeProbe := false
	if p.awaitingProbeSession && p.circuit.state == circuitOpen {
		ts.probing.Store(true)
		ts.probeGen = 0
		p.awaitingProbeSession = false
		wakeProbe = true
	}

	p.sessions = append(p.sessions, ts)
	sc.mu.Unlock()

	for _, victim := range capVictims {
		go victim.forceClose()
	}

	if wakeProbe {
		sc.notifyProbeReady()
	} else {
		sc.notifyCapacity()
	}
	sc.fireOnChange()

	go func() {
		// Wait on AcceptStream rather than CloseChan alone: xtaci/smux signals
		// remote EOF/socket errors on chSocketReadError without closing die
		// until keepalive timeout (40s). AcceptStream unblocks immediately on
		// socket read errors, protocol errors, and local Close().
		for {
			st, err := sess.AcceptStream()
			if err != nil {
				ts.forceClose()
				sc.removeSession(ts)
				return
			}
			_ = st.Close()
		}
	}()

	return ts
}

func (sc *pathScheduler) removeSessionLocked(ts *trackedSession) bool {
	if p, ok := sc.paths[ts.pathName]; ok {
		for i, cur := range p.sessions {
			if cur == ts {
				p.sessions = append(p.sessions[:i], p.sessions[i+1:]...)
				return true
			}
		}
	}
	return false
}

func (sc *pathScheduler) removeSession(ts *trackedSession) {
	if ts == nil {
		return
	}
	ts.closed.Store(true)

	sc.mu.Lock()
	removed := sc.removeSessionLocked(ts)
	sc.mu.Unlock()

	if removed {
		sc.fireOnChange()
	}
}

// markSessionFailed evicts a session that failed OpenStream/SendBinaryString,
// records the eviction against the path circuit breaker, and forces its
// underlying connection closed without ratcheting desiredPool via SG_Chan.
func (sc *pathScheduler) markSessionFailed(ts *trackedSession) {
	if ts == nil {
		return
	}
	ts.closed.Store(true)
	now := sc.now()
	nowNs := now.UnixNano()

	sc.mu.Lock()
	removed := sc.removeSessionLocked(ts)
	if p, ok := sc.paths[ts.pathName]; ok {
		p.openErrors.Add(1)
		if removed {
			healthyLeft := sc.countHealthySessionsLocked(p, nowNs)
			if p.circuit.recordEviction(now, healthyLeft, p.basePool) {
				notifyPathStateLocked(p, utils.PathStateDemoted)
			}
		}
	}
	sc.mu.Unlock()

	go ts.forceClose()
	if removed {
		sc.notifyCapacity()
	}
	sc.fireOnChange()
}

type stallRecordResult struct {
	evicted      bool
	strikes      int32
	cooldown     time.Duration
	tcpLevel     network.TCPHealthLevel
	tcpInfo      network.TCPHealthInfo
	scaleTargets []chan struct{}
}

// recordSessionStall penalizes a session whose stream closed with 0 bytes from
// the remote side after waiting past the stall threshold. On the first strike
// (when TCP_INFO does not also indicate a degraded socket) the session is placed
// on cooldown so new streams route elsewhere; once consecutive stalls reach
// maxStallsBeforeEvict (or TCP_INFO corroborates degradation), the session is
// evicted and force-closed so the client dials a fresh replacement TCP socket.
func (sc *pathScheduler) recordSessionStall(ts *trackedSession, now time.Time, firstLocalDataNs int64) stallRecordResult {
	if ts == nil || ts.closed.Load() {
		return stallRecordResult{}
	}

	var info network.TCPHealthInfo
	if sc.tcpProbe != nil {
		info = sc.tcpProbe(ts.rawConn)
		if info.Supported {
			infoCopy := info
			ts.lastTCPInfo.Store(&infoCopy)
		}
	}
	level := network.ClassifyTCPHealth(info)

	sc.mu.Lock()
	if ts.closed.Load() {
		sc.mu.Unlock()
		return stallRecordResult{}
	}

	ts.healthMu.Lock()
	ts.stallOpActive.Add(1)
	if firstLocalDataNs > 0 && ts.lastProgressNs.Load() >= firstLocalDataNs {
		ts.stallOpActive.Add(-1)
		ts.healthMu.Unlock()
		sc.mu.Unlock()
		return stallRecordResult{}
	}

	// Overlapping 0-byte timeouts from the same concurrent burst (streams that
	// started at or before the previous strike) do not advance the strike count
	// unless kernel TCP_INFO independently corroborates transport degradation.
	prevStallNs := ts.lastStallNs.Load()
	if firstLocalDataNs > 0 && prevStallNs > 0 && firstLocalDataNs <= prevStallNs && level == network.TCPHealthHealthy {
		curStrikes := ts.consecutiveStalls.Load()
		cooldown := sc.stallCooldown * time.Duration(curStrikes)
		if cooldown <= 0 {
			cooldown = sc.stallCooldown
		}
		const maxStallCooldown = 30 * time.Second
		if cooldown > maxStallCooldown {
			cooldown = maxStallCooldown
		}
		untilNs := now.Add(cooldown).UnixNano()
		if untilNs > ts.cooldownUntilNs.Load() {
			ts.cooldownUntilNs.Store(untilNs)
		}
		ts.stallOpActive.Add(-1)
		ts.healthMu.Unlock()
		sc.mu.Unlock()
		return stallRecordResult{
			evicted:  false,
			strikes:  curStrikes,
			cooldown: cooldown,
			tcpLevel: level,
			tcpInfo:  info,
		}
	}

	p := sc.paths[ts.pathName]
	if p != nil {
		p.stalledStreams.Add(1)
	}

	strikes := ts.consecutiveStalls.Add(1)
	ts.lastStallNs.Store(now.UnixNano())
	if level != network.TCPHealthHealthy {
		ts.tcpDegraded.Store(true)
	}

	shouldEvict := strikes >= sc.maxStallsBeforeEvict || level != network.TCPHealthHealthy
	if shouldEvict {
		ts.closed.Store(true)
		sc.removeSessionLocked(ts)
		var scaleTargets []chan struct{}
		if p != nil {
			p.stallEvictions.Add(1)
			healthyLeft := sc.countHealthySessionsLocked(p, now.UnixNano())
			if p.circuit.recordEviction(now, healthyLeft, p.basePool) {
				notifyPathStateLocked(p, utils.PathStateDemoted)
			}
			if len(p.sessions) == 0 {
				sc.maybeQueueScaleLocked(p, now, &scaleTargets)
			}
		}
		ts.stallOpActive.Add(-1)
		ts.healthMu.Unlock()
		sc.mu.Unlock()
		go ts.forceClose()
		sc.notifyCapacity()
		sc.fireOnChange()
		return stallRecordResult{
			evicted:      true,
			strikes:      strikes,
			tcpLevel:     level,
			tcpInfo:      info,
			scaleTargets: scaleTargets,
		}
	}

	cooldown := sc.stallCooldown * time.Duration(strikes)
	const maxStallCooldown = 30 * time.Second
	if cooldown > maxStallCooldown {
		cooldown = maxStallCooldown
	}
	ts.cooldownUntilNs.Store(now.Add(cooldown).UnixNano())
	ts.stallOpActive.Add(-1)
	ts.healthMu.Unlock()
	sc.mu.Unlock()

	return stallRecordResult{
		evicted:  false,
		strikes:  strikes,
		cooldown: cooldown,
		tcpLevel: level,
		tcpInfo:  info,
	}
}

type evictedSessionInfo struct {
	sessionID uint64
	pathName  string
	level     network.TCPHealthLevel
	info      network.TCPHealthInfo
}

// probeSessionsHealth inspects live sessions via tcpProbe (Linux TCP_INFO) to
// deprioritize degraded flows and proactively evict severely wedged sockets.
func (sc *pathScheduler) probeSessionsHealth() ([]evictedSessionInfo, []chan struct{}) {
	if sc.tcpProbe == nil {
		return nil, nil
	}

	sc.mu.Lock()
	sc.pruneClosedLocked()
	var targets []*trackedSession
	for _, p := range sc.paths {
		targets = append(targets, p.sessions...)
	}
	sc.mu.Unlock()

	if len(targets) == 0 {
		return nil, nil
	}

	type probeOutcome struct {
		info  network.TCPHealthInfo
		level network.TCPHealthLevel
	}
	outcomes := make(map[*trackedSession]probeOutcome, len(targets))
	for _, ts := range targets {
		if ts.closed.Load() {
			continue
		}
		info := sc.tcpProbe(ts.rawConn)
		if !info.Supported {
			continue
		}
		infoCopy := info
		ts.lastTCPInfo.Store(&infoCopy)
		outcomes[ts] = probeOutcome{
			info:  info,
			level: network.ClassifyTCPHealth(info),
		}
	}
	if len(outcomes) == 0 {
		return nil, nil
	}

	now := sc.now()
	nowNs := now.UnixNano()
	var (
		victims      []*trackedSession
		evicted      []evictedSessionInfo
		scaleTargets []chan struct{}
	)

	sc.mu.Lock()
	sc.pruneClosedLocked()
	for _, p := range sc.paths {
		healthyCount := 0
		for _, ts := range p.sessions {
			if out, ok := outcomes[ts]; ok && out.level == network.TCPHealthHealthy && !ts.isPenalized(nowNs) {
				healthyCount++
			}
		}

		evictedFromPath := 0
		kept := p.sessions[:0]
		for _, ts := range p.sessions {
			out, ok := outcomes[ts]
			if !ok {
				kept = append(kept, ts)
				continue
			}

			switch out.level {
			case network.TCPHealthHealthy:
				ts.tcpDegraded.Store(false)
				ts.tcpDegradedTicks.Store(0)
				kept = append(kept, ts)

			case network.TCPHealthDegraded:
				ts.tcpDegraded.Store(true)
				ticks := ts.tcpDegradedTicks.Add(1)
				if ticks >= sc.tcpDegradedEvictTicks && (healthyCount > 0 || ts.consecutiveStalls.Load() > 0) {
					ts.closed.Store(true)
					evictedFromPath++
					p.tcpEvictions.Add(1)
					victims = append(victims, ts)
					evicted = append(evicted, evictedSessionInfo{
						sessionID: ts.id,
						pathName:  ts.pathName,
						level:     out.level,
						info:      out.info,
					})
				} else {
					kept = append(kept, ts)
				}

			case network.TCPHealthSevere:
				ts.tcpDegraded.Store(true)
				ts.closed.Store(true)
				evictedFromPath++
				p.tcpEvictions.Add(1)
				victims = append(victims, ts)
				evicted = append(evicted, evictedSessionInfo{
					sessionID: ts.id,
					pathName:  ts.pathName,
					level:     out.level,
					info:      out.info,
				})
			}
		}
		p.sessions = kept
		if evictedFromPath > 0 {
			healthyLeft := sc.countHealthySessionsLocked(p, nowNs)
			tripped := false
			for i := 0; i < evictedFromPath; i++ {
				if p.circuit.recordEviction(now, healthyLeft, p.basePool) {
					tripped = true
				}
			}
			if tripped {
				notifyPathStateLocked(p, utils.PathStateDemoted)
			}
			if len(p.sessions) == 0 {
				sc.maybeQueueScaleLocked(p, now, &scaleTargets)
			}
		}
	}
	sc.mu.Unlock()

	for _, ts := range victims {
		go ts.forceClose()
	}
	if len(victims) > 0 {
		sc.fireOnChange()
	}
	return evicted, scaleTargets
}

// decaySurplusSessions safely drains idle surplus sessions above basePool.
// Idle penalized zombies above basePool are drained immediately regardless of
// recent scale requests so half-dead sessions behind a proxy cannot linger;
// healthy surplus sessions drain at most one per tick after idleThreshold.
func (sc *pathScheduler) decaySurplusSessions(idleThreshold time.Duration) int {
	if idleThreshold <= 0 {
		return 0
	}
	now := sc.now()
	nowNs := now.UnixNano()
	var victims []*trackedSession

	sc.mu.Lock()
	sc.pruneClosedLocked()
	for _, p := range sc.paths {
		basePool := p.basePool
		if basePool < 1 {
			basePool = 1
		}
		if len(p.sessions) <= basePool {
			continue
		}

		// Pass 1: always drain idle penalized surplus sessions above basePool (skip probing).
		surplus := len(p.sessions) - basePool
		kept := p.sessions[:0]
		for _, ts := range p.sessions {
			if surplus > 0 && !ts.probing.Load() && ts.activeStreams.Load() == 0 && ts.isPenalized(nowNs) {
				ts.closed.Store(true)
				victims = append(victims, ts)
				surplus--
				continue
			}
			kept = append(kept, ts)
		}
		p.sessions = kept

		if len(p.sessions) <= basePool {
			continue
		}
		if !p.lastScaleReq.IsZero() && now.Sub(p.lastScaleReq) < idleThreshold {
			continue
		}
		// Pass 2: drain at most one idle healthy surplus session past idleThreshold (skip probing).
		victimIdx := -1
		for i, ts := range p.sessions {
			if !ts.probing.Load() && ts.activeStreams.Load() == 0 && now.Sub(time.Unix(0, ts.lastIdleNs.Load())) >= idleThreshold {
				victimIdx = i
				break
			}
		}
		if victimIdx >= 0 {
			ts := p.sessions[victimIdx]
			ts.closed.Store(true)
			p.sessions = append(p.sessions[:victimIdx], p.sessions[victimIdx+1:]...)
			victims = append(victims, ts)
		}
	}
	sc.mu.Unlock()

	for _, ts := range victims {
		go ts.forceClose()
	}
	if len(victims) > 0 {
		sc.fireOnChange()
	}
	return len(victims)
}

// recordClientSessionEvict immediately removes and force-closes sessions
// identified by clientSessionIDs (eliminating zombies behind local proxies even
// when WAN FINs are dropped). Only accepts notices from the currently active
// control connection conn so superseded control loops cannot mutate a new client.
func (sc *pathScheduler) recordClientSessionEvict(pathName string, conn *websocket.Conn, clientSessionIDs []uint64, reason utils.EvictReason, now time.Time) (removed int, tripped bool) {
	if len(clientSessionIDs) == 0 {
		return 0, false
	}
	if now.IsZero() {
		now = sc.now()
	}
	nowNs := now.UnixNano()

	idSet := make(map[uint64]struct{}, len(clientSessionIDs))
	for _, id := range clientSessionIDs {
		if id > 0 {
			idSet[id] = struct{}{}
		}
	}

	var victims []*trackedSession
	sc.mu.Lock()
	p, ok := sc.paths[pathName]
	if !ok || p.controlConn != conn {
		sc.mu.Unlock()
		return 0, false
	}

	const maxEvictedSessionIDs = 4096
	if len(idSet) > 0 {
		if p.evictedClientSessions == nil {
			p.evictedClientSessions = make(map[uint64]struct{}, len(idSet))
		}
		for id := range idSet {
			if len(p.evictedClientSessions) >= maxEvictedSessionIDs {
				p.evictedClientSessions = make(map[uint64]struct{}, len(idSet))
			}
			p.evictedClientSessions[id] = struct{}{}
		}
	}

	if len(idSet) > 0 && len(p.sessions) > 0 {
		kept := p.sessions[:0]
		for _, ts := range p.sessions {
			if _, hit := idSet[ts.clientSessionID]; hit {
				ts.closed.Store(true)
				victims = append(victims, ts)
				continue
			}
			kept = append(kept, ts)
		}
		p.sessions = kept
	}
	removed = len(victims)

	if reason == utils.EvictReasonTCPSevere || reason == utils.EvictReasonTCPDegraded {
		const maxSeenEvictIDs = 2048
		if p.seenClientEvicts == nil {
			p.seenClientEvicts = make(map[uint64]struct{})
		}
		healthyLeft := sc.countHealthySessionsLocked(p, nowNs)
		for _, id := range clientSessionIDs {
			if id > 0 {
				if _, dup := p.seenClientEvicts[id]; dup {
					continue
				}
				if len(p.seenClientEvicts) >= maxSeenEvictIDs {
					p.seenClientEvicts = make(map[uint64]struct{})
				}
				p.seenClientEvicts[id] = struct{}{}
			}
			if p.circuit.recordEviction(now, healthyLeft, p.basePool) {
				tripped = true
			}
		}
		if tripped {
			notifyPathStateLocked(p, utils.PathStateDemoted)
		}
	}
	sc.mu.Unlock()

	for _, ts := range victims {
		go ts.forceClose()
	}
	if removed > 0 || tripped {
		sc.notifyCapacity()
		sc.fireOnChange()
	}
	return removed, tripped
}

func (sc *pathScheduler) countHealthySessionsLocked(p *serverPathState, nowNs int64) int {
	n := 0
	for _, ts := range p.sessions {
		if !ts.closed.Load() && !ts.isPenalized(nowNs) {
			n++
		}
	}
	return n
}

// recordClientPathHealth ingests client-reported WAN TCP_INFO state for a path
// from its active control connection conn and trips the path circuit
// immediately when WAN collapse is reported.
func (sc *pathScheduler) recordClientPathHealth(pathName string, conn *websocket.Conn, h utils.PathHealthSignal, now time.Time) bool {
	if now.IsZero() {
		now = sc.now()
	}
	sc.mu.Lock()
	p, ok := sc.paths[pathName]
	if !ok || p.controlConn != conn {
		sc.mu.Unlock()
		return false
	}
	p.hasClientHealth = true
	p.clientHealth = h
	tripped := p.circuit.recordClientHealth(now, h, p.basePool)
	if tripped {
		notifyPathStateLocked(p, utils.PathStateDemoted)
	}
	sc.mu.Unlock()

	if tripped {
		sc.notifyCapacity()
		sc.fireOnChange()
	}
	return tripped
}

// takeDueProbes returns at most one synthetic probe task per demoted path whose
// backoff cooldown has elapsed. Only idle sessions are reserved for probing so
// a failed probe can never tear down live user streams; if no idle session is
// available and the path is below maxPool, queues a single scale-up request for
// a dedicated probe socket.
func (sc *pathScheduler) takeDueProbes(now time.Time) ([]probeTask, []chan struct{}) {
	if now.IsZero() {
		now = sc.now()
	}
	nowNs := now.UnixNano()

	sc.mu.Lock()
	defer sc.mu.Unlock()

	sc.pruneClosedLocked()

	var (
		tasks        []probeTask
		scaleTargets []chan struct{}
	)
	for _, p := range sc.paths {
		if !p.controlUp || !p.circuit.shouldStartProbe(now) {
			continue
		}

		// 1. Prefer an idle session already pre-reserved by addSessionWithClientID
		//    specifically for this pending probe (probeGen == 0).
		var chosen *trackedSession
		for i := len(p.sessions) - 1; i >= 0; i-- {
			ts := p.sessions[i]
			if ts.probing.Load() && ts.probeGen == 0 && ts.activeStreams.Load() == 0 {
				chosen = ts
				break
			}
		}
		// 2. Otherwise prefer the newest unpenalized IDLE session; fall back to newest IDLE session.
		if chosen == nil {
			for i := len(p.sessions) - 1; i >= 0; i-- {
				ts := p.sessions[i]
				if ts.activeStreams.Load() == 0 && !ts.probing.Load() && !ts.isPenalized(nowNs) {
					chosen = ts
					break
				}
			}
		}
		if chosen == nil {
			for i := len(p.sessions) - 1; i >= 0; i-- {
				ts := p.sessions[i]
				if ts.activeStreams.Load() == 0 && !ts.probing.Load() {
					chosen = ts
					break
				}
			}
		}
		if chosen == nil {
			// Either 0 sessions exist or every session is carrying live fallback
			// user streams; request a dedicated idle probe socket if below maxPool.
			if len(p.sessions) == 0 || (p.maxPool > 0 && len(p.sessions) < p.maxPool) {
				p.awaitingProbeSession = true
				sc.maybeQueueScaleLocked(p, now, &scaleTargets)
			}
			continue
		}

		p.awaitingProbeSession = false
		gen := p.circuit.markProbeStarted()
		chosen.probeGen = gen
		chosen.probing.Store(true)
		tasks = append(tasks, probeTask{
			pathName: p.name,
			clientID: p.clientID,
			epoch:    p.epoch,
			gen:      gen,
			session:  chosen,
		})
	}
	return tasks, scaleTargets
}

// completeProbe applies the outcome of a synthetic data probe if and only if
// the probe generation, clientID, and epoch are still current. Session probing
// reservation is ONLY released or evicted under sc.mu after generation check so
// stale probes can never unreserve a newer probe or expose a failed session to
// user traffic.
func (sc *pathScheduler) completeProbe(task probeTask, passed bool, tcpLevel network.TCPHealthLevel, now time.Time) (promoted bool, nextBackoff time.Duration) {
	if now.IsZero() {
		now = sc.now()
	}

	var victim *trackedSession
	sc.mu.Lock()
	p, ok := sc.paths[task.pathName]
	if !ok || p.clientID != task.clientID || (task.epoch > 0 && p.epoch != task.epoch) {
		sc.mu.Unlock()
		return false, 0
	}

	probeOK := passed && tcpLevel == network.TCPHealthHealthy && task.session != nil && !task.session.closed.Load()
	applied, promoted, nextBackoff := p.circuit.recordProbeResult(now, task.gen, probeOK, p.clientHealth.TotalTCPEvictions)
	if !applied {
		// If this exact probe generation somehow remained reserved in p.sessions,
		// evict it cleanly rather than unreserving a session whose watchdog may fire.
		if task.session != nil && task.session.probing.Load() && task.session.probeGen == task.gen && !task.session.closed.Load() {
			task.session.closed.Store(true)
			sc.removeSessionLocked(task.session)
			victim = task.session
		}
		sc.mu.Unlock()
		if victim != nil {
			go victim.forceClose()
		}
		return false, 0
	}
	if probeOK {
		task.session.tcpDegraded.Store(false)
		task.session.tcpDegradedTicks.Store(0)
		task.session.recordRemoteProgress(now.UnixNano())
		task.session.probeGen = 0
		task.session.probing.Store(false)
		p.awaitingProbeSession = false
		if promoted {
			notifyPathStateLocked(p, utils.PathStatePromoted)
		}
	} else if task.session != nil && !task.session.closed.Load() && task.session.activeStreams.Load() == 0 {
		// Keep probing=true until removed under sc.mu so acquireSession can never
		// select a failed probe session.
		task.session.closed.Store(true)
		sc.removeSessionLocked(task.session)
		victim = task.session
	}
	sc.mu.Unlock()

	if victim != nil {
		go victim.forceClose()
	}
	sc.notifyCapacity()
	sc.fireOnChange()
	return promoted, nextBackoff
}

func (sc *pathScheduler) recordStreamOpened(pathName string) {
	sc.mu.Lock()
	if p, ok := sc.paths[pathName]; ok {
		p.totalStreams.Add(1)
	}
	sc.mu.Unlock()
}

func (sc *pathScheduler) pruneClosedLocked() {
	for _, p := range sc.paths {
		if len(p.sessions) == 0 {
			continue
		}
		kept := p.sessions[:0]
		for _, ts := range p.sessions {
			if ts.closed.Load() || ts.session.IsClosed() {
				ts.closed.Store(true)
				continue
			}
			kept = append(kept, ts)
		}
		p.sessions = kept
	}
}

func (sc *pathScheduler) maybeQueueScaleLocked(p *serverPathState, now time.Time, targets *[]chan struct{}) {
	if !p.controlUp || p.reqNewConnChan == nil {
		return
	}
	if now.Sub(p.lastScaleReq) < sc.scaleCooldown {
		return
	}
	p.lastScaleReq = now
	*targets = append(*targets, p.reqNewConnChan)
}

// selectSessionLocked picks a non-full session in p using per-path round-robin
// rather than global minimum activeStreams (which acts as a blackhole magnet
// when stalled sessions drop back to 0 active streams after caller timeouts).
// Non-penalized sessions are always preferred over cooled-down, suspect, or
// TCP_INFO-degraded sessions.
func (sc *pathScheduler) selectSessionLocked(p *serverPathState, nowNs int64) (
	best *trackedSession,
	bestIdx int,
	healthy bool,
	hasHealthySession bool,
	pathActive int32,
	pathMax int32,
) {
	n := len(p.sessions)
	if n == 0 {
		return nil, -1, false, false, 0, 0
	}

	start := int(p.sessionRR % uint64(n))

	type fallbackScore struct {
		strikes     int32
		tcpDegraded int
		inCooldown  int
		suspect     int32
		coolUntilNs int64
	}
	betterFallback := func(a, b fallbackScore) bool {
		if a.strikes != b.strikes {
			return a.strikes < b.strikes
		}
		if a.tcpDegraded != b.tcpDegraded {
			return a.tcpDegraded < b.tcpDegraded
		}
		if a.inCooldown != b.inCooldown {
			return a.inCooldown < b.inCooldown
		}
		if a.suspect != b.suspect {
			return a.suspect < b.suspect
		}
		return a.coolUntilNs < b.coolUntilNs
	}

	var (
		bestFallback      *trackedSession
		bestFallbackIdx   = -1
		bestFallbackScore fallbackScore
	)

	for offset := 0; offset < n; offset++ {
		idx := (start + offset) % n
		ts := p.sessions[idx]
		if ts.probing.Load() {
			continue
		}
		active := ts.activeStreams.Load()
		pathActive += active
		pathMax += ts.maxStreams

		penalized := ts.isPenalized(nowNs)
		if !penalized {
			hasHealthySession = true
		}

		if active >= ts.maxStreams {
			continue
		}

		if !penalized {
			if best == nil {
				best = ts
				bestIdx = idx
				healthy = true
			}
			continue
		}

		if best != nil {
			continue
		}

		cool := ts.cooldownUntilNs.Load()
		score := fallbackScore{
			strikes:     ts.consecutiveStalls.Load(),
			coolUntilNs: cool,
		}
		if ts.tcpDegraded.Load() {
			score.tcpDegraded = 1
		}
		if cool > nowNs {
			score.inCooldown = 1
		}
		if ts.hasActiveSuspect() {
			score.suspect = ts.suspectStreams.Load()
		}
		if bestFallback == nil || betterFallback(score, bestFallbackScore) {
			bestFallback = ts
			bestFallbackIdx = idx
			bestFallbackScore = score
		}
	}

	if best != nil {
		return best, bestIdx, true, hasHealthySession, pathActive, pathMax
	}
	return bestFallback, bestFallbackIdx, false, hasHealthySession, pathActive, pathMax
}

// acquireSession selects a live session from the highest-priority (lowest priority number)
// healthy tier with available stream capacity, skipping any paths in excludePaths.
// Within each path, sessions are selected via round-robin across non-penalized
// sessions. An unhealthy tier (0 healthy sessions or circuit-open) is skipped even
// when spillover is false so traffic fails over to a healthy lower-priority tier;
// healthy saturation still honors spillover=false by holding and scaling up.
// If no healthy tier exists anywhere, falls back to the least-penalized session.
func (sc *pathScheduler) acquireSession(spillover bool, excludePaths map[string]struct{}) (*trackedSession, []chan struct{}, acquireResult) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	sc.pruneClosedLocked()

	tiersMap := make(map[int][]*serverPathState)
	for _, p := range sc.paths {
		if !p.controlUp || len(p.sessions) == 0 {
			continue
		}
		if _, excluded := excludePaths[p.name]; excluded {
			continue
		}
		tiersMap[p.priority] = append(tiersMap[p.priority], p)
	}

	if len(tiersMap) == 0 {
		return nil, nil, acquireNoPath
	}

	tiers := make([]int, 0, len(tiersMap))
	for prio := range tiersMap {
		tiers = append(tiers, prio)
	}
	sort.Ints(tiers)

	now := sc.now()
	nowNs := now.UnixNano()
	var scaleTargets []chan struct{}

	type pathChoice struct {
		path          *serverPathState
		bestSession   *trackedSession
		bestIdx       int
		healthy       bool
		activeStreams int32
		maxStreams    int32
		loadRatio     float64
	}

	pickChoice := func(pool []pathChoice) pathChoice {
		startIdx := int(sc.rrCounter % uint64(len(pool)))
		chosen := pool[startIdx]
		for offset := 1; offset < len(pool); offset++ {
			cand := pool[(startIdx+offset)%len(pool)]
			if cand.loadRatio+1e-9 < chosen.loadRatio {
				chosen = cand
			}
		}
		sc.rrCounter++
		return chosen
	}

	var (
		nonDemotedFallback           []pathChoice
		demotedFallback              []pathChoice
		nonDemotedUnhealthySaturated []*serverPathState
		demotedUnhealthySaturated    []*serverPathState
		hadHealthySaturated          bool
	)

	for _, prio := range tiers {
		candidates := tiersMap[prio]
		// Sort deterministically by name so round-robin tie-breaking is stable.
		sort.Slice(candidates, func(i, j int) bool {
			return candidates[i].name < candidates[j].name
		})

		var (
			healthyAvailable      []*pathChoice
			healthySaturated      []*serverPathState
			tierNonDemotedDegrade []pathChoice
			tierDemotedDegrade    []pathChoice
		)

		for _, p := range candidates {
			bestSess, bestIdx, healthy, hasHealthySession, pathActive, pathMax := sc.selectSessionLocked(p, nowNs)
			w := p.weight
			if w < 1 {
				w = 1
			}
			demoted := p.circuit.isDemoted()
			if !demoted && bestSess != nil && healthy {
				choice := pathChoice{
					path:          p,
					bestSession:   bestSess,
					bestIdx:       bestIdx,
					healthy:       true,
					activeStreams: pathActive,
					maxStreams:    pathMax,
					loadRatio:     float64(pathActive) / float64(w),
				}
				healthyAvailable = append(healthyAvailable, &choice)
			} else if !demoted && hasHealthySession {
				healthySaturated = append(healthySaturated, p)
			} else if bestSess != nil {
				choice := pathChoice{
					path:          p,
					bestSession:   bestSess,
					bestIdx:       bestIdx,
					healthy:       false,
					activeStreams: pathActive,
					maxStreams:    pathMax,
					loadRatio:     float64(pathActive) / float64(w),
				}
				if demoted {
					tierDemotedDegrade = append(tierDemotedDegrade, choice)
				} else {
					tierNonDemotedDegrade = append(tierNonDemotedDegrade, choice)
				}
			} else if p.maxPool <= 0 || len(p.sessions) < p.maxPool {
				// All sessions on this path are penalized and full (or reserved for
				// probing): keep for bounded last-resort scale-up ONLY if no healthy
				// or usable fallback tier exists anywhere.
				if demoted {
					demotedUnhealthySaturated = append(demotedUnhealthySaturated, p)
				} else {
					nonDemotedUnhealthySaturated = append(nonDemotedUnhealthySaturated, p)
				}
			}
		}

		if len(healthyAvailable) > 0 {
			pool := make([]pathChoice, len(healthyAvailable))
			for i, c := range healthyAvailable {
				pool[i] = *c
			}
			chosen := pickChoice(pool)
			chosen.path.sessionRR = uint64((chosen.bestIdx + 1) % len(chosen.path.sessions))

			chosen.bestSession.activeStreams.Add(1)
			chosen.bestSession.lastIdleNs.Store(nowNs)
			newActive := chosen.activeStreams + 1
			if newActive >= chosen.maxStreams || newActive*4 >= chosen.maxStreams*3 {
				sc.maybeQueueScaleLocked(chosen.path, now, &scaleTargets)
			}
			return chosen.bestSession, scaleTargets, acquireOK
		}

		if len(healthySaturated) > 0 {
			hadHealthySaturated = true
			for _, p := range healthySaturated {
				sc.maybeQueueScaleLocked(p, now, &scaleTargets)
			}
			if !spillover {
				return nil, scaleTargets, acquireSaturated
			}
			continue
		}

		// Every path in this tier is unhealthy: skip it without spamming SG_Chan,
		// preferring non-demoted fallback paths over circuit-open ones if no healthy tier exists.
		if len(nonDemotedFallback) == 0 && len(tierNonDemotedDegrade) > 0 {
			nonDemotedFallback = tierNonDemotedDegrade
		}
		if len(demotedFallback) == 0 && len(tierDemotedDegrade) > 0 {
			demotedFallback = tierDemotedDegrade
		}
	}

	if hadHealthySaturated {
		return nil, scaleTargets, acquireSaturated
	}

	fallbackPool := nonDemotedFallback
	if len(fallbackPool) == 0 {
		fallbackPool = demotedFallback
	}
	if len(fallbackPool) > 0 {
		chosen := pickChoice(fallbackPool)
		chosen.path.sessionRR = uint64((chosen.bestIdx + 1) % len(chosen.path.sessions))

		chosen.bestSession.activeStreams.Add(1)
		chosen.bestSession.lastIdleNs.Store(nowNs)
		if !chosen.path.circuit.isDemoted() {
			sc.maybeQueueScaleLocked(chosen.path, now, &scaleTargets)
		}
		return chosen.bestSession, scaleTargets, acquireOK
	}

	// Last resort: every path across all tiers is both penalized and saturated.
	// Request scale-up (preferring non-demoted paths) so single-path tunnels can
	// obtain a fresh socket instead of timing out indefinitely.
	unhealthyTargets := nonDemotedUnhealthySaturated
	if len(unhealthyTargets) == 0 {
		unhealthyTargets = demotedUnhealthySaturated
	}
	for _, p := range unhealthyTargets {
		sc.maybeQueueScaleLocked(p, now, &scaleTargets)
	}

	return nil, scaleTargets, acquireSaturated
}

func (sc *pathScheduler) snapshot() web.PathStatusReport {
	now := sc.now()
	nowNs := now.UnixNano()

	type capturedPath struct {
		name            string
		priority        int
		weight          int
		basePool        int
		controlUp       bool
		lastHeartbeat   time.Time
		lastRTTMs       float64
		ewmaRTTMs       float64
		hasRTT          bool
		totalStreams    uint64
		openErrors      uint64
		heartbeatErrors uint64
		stalledStreams  uint64
		stallEvictions  uint64
		tcpEvictions    uint64
		circuit         pathCircuitSnapshot
		demoted         bool
		hasClientHealth bool
		clientHealth    utils.PathHealthSignal
		sessions        []*trackedSession
	}

	sc.mu.Lock()
	sc.pruneClosedLocked()
	captured := make([]capturedPath, 0, len(sc.paths))
	for _, p := range sc.paths {
		sessCopy := make([]*trackedSession, len(p.sessions))
		copy(sessCopy, p.sessions)
		captured = append(captured, capturedPath{
			name:            p.name,
			priority:        p.priority,
			weight:          p.weight,
			basePool:        p.basePool,
			controlUp:       p.controlUp,
			lastHeartbeat:   p.lastHeartbeat,
			lastRTTMs:       p.lastRTTMs,
			ewmaRTTMs:       p.ewmaRTTMs,
			hasRTT:          p.hasRTT,
			totalStreams:    p.totalStreams.Load(),
			openErrors:      p.openErrors.Load(),
			heartbeatErrors: p.heartbeatErrors.Load(),
			stalledStreams:  p.stalledStreams.Load(),
			stallEvictions:  p.stallEvictions.Load(),
			tcpEvictions:    p.tcpEvictions.Load(),
			circuit:         p.circuit.snapshot(now),
			demoted:         p.circuit.isDemoted(),
			hasClientHealth: p.hasClientHealth,
			clientHealth:    p.clientHealth,
			sessions:        sessCopy,
		})
	}
	sc.mu.Unlock()

	snapshots := make([]web.PathSnapshot, 0, len(captured))
	healthyTier := 0
	nonDemotedFallbackTier := 0
	demotedFallbackTier := 0

	for _, p := range captured {
		var activeStreams, maxStreams int32
		schedulableSessions := 0
		schedulableHealthy := 0
		sessionSnaps := make([]web.SessionSnapshot, 0, len(p.sessions))

		for _, ts := range p.sessions {
			active := ts.activeStreams.Load()
			activeStreams += active
			maxStreams += ts.maxStreams
			isProbing := ts.probing.Load()
			if !isProbing {
				schedulableSessions++
			}

			info := ts.lastTCPInfo.Load()
			if info == nil && sc.tcpProbe != nil && !ts.closed.Load() {
				probed := sc.tcpProbe(ts.rawConn)
				if probed.Supported {
					info = &probed
					ts.lastTCPInfo.Store(info)
				}
			}

			var coolRemMs int64
			if untilNs := ts.cooldownUntilNs.Load(); untilNs > nowNs {
				coolRemMs = (untilNs - nowNs) / int64(time.Millisecond)
				if coolRemMs < 1 {
					coolRemMs = 1
				}
			}
			suspect := 0
			if ts.hasActiveSuspect() {
				suspect = int(ts.suspectStreams.Load())
			}
			tcpDeg := ts.tcpDegraded.Load()

			health := "healthy"
			switch {
			case tcpDeg:
				health = "degraded"
			case coolRemMs > 0:
				health = "cooldown"
			case suspect > 0:
				health = "suspect"
			}
			if !isProbing && health == "healthy" {
				schedulableHealthy++
			}

			ss := web.SessionSnapshot{
				ID:                  ts.id,
				ActiveStreams:       int(active),
				MaxStreams:          int(ts.maxStreams),
				Health:              health,
				ConsecutiveStalls:   int(ts.consecutiveStalls.Load()),
				SuspectStreams:      suspect,
				CooldownRemainingMs: coolRemMs,
				TCPDegraded:         tcpDeg,
			}
			if info != nil && info.Supported {
				ss.HasTCPInfo = true
				ss.Loopback = info.Loopback
				ss.Cwnd = info.SndCwnd
				ss.RTTMs = float64(info.RTT.Microseconds()) / 1000.0
				ss.RTOMs = float64(info.RTO.Microseconds()) / 1000.0
				ss.Unacked = info.Unacked
				ss.Retrans = info.Retrans
				ss.TotalRetrans = info.TotalRetrans
				ss.Lost = info.Lost
				ss.Backoff = info.Backoff
				ss.Retransmits = info.Retransmits
			}
			sessionSnaps = append(sessionSnaps, ss)
		}

		liveSessions := len(p.sessions)
		up := p.controlUp && liveSessions > 0

		var hbAgeMs int64 = -1
		if !p.lastHeartbeat.IsZero() {
			hbAgeMs = now.Sub(p.lastHeartbeat).Milliseconds()
			if hbAgeMs < 0 {
				hbAgeMs = 0
			}
		}

		snap := web.PathSnapshot{
			Name:                   p.name,
			Priority:               p.priority,
			Weight:                 p.weight,
			Up:                     up,
			ControlUp:              p.controlUp,
			ActiveSessions:         liveSessions,
			TargetPool:             p.basePool,
			ActiveStreams:          int(activeStreams),
			MaxStreams:             int(maxStreams),
			HasRTT:                 p.hasRTT,
			LastRTTMs:              p.lastRTTMs,
			EWMARTTMs:              p.ewmaRTTMs,
			LastHeartbeatAgeMs:     hbAgeMs,
			TotalStreams:           p.totalStreams,
			OpenErrors:             p.openErrors,
			HeartbeatErrors:        p.heartbeatErrors,
			StalledStreams:         p.stalledStreams,
			StallEvictions:         p.stallEvictions,
			TCPEvictions:           p.tcpEvictions,
			CircuitState:           p.circuit.state,
			CircuitCooldownMs:      p.circuit.cooldownMs,
			CircuitTrips:           p.circuit.trips,
			ProbesTotal:            p.circuit.probesTotal,
			ProbesSucceeded:        p.circuit.probesSucceeded,
			ProbeFailures:          p.circuit.probeFails,
			ClientHasHealth:        p.hasClientHealth,
			ClientHealthySessions:  int(p.clientHealth.HealthySessions),
			ClientDegradedSessions: int(p.clientHealth.DegradedSessions),
			ClientTCPEvictions:     p.clientHealth.TotalTCPEvictions,
			ClientThrottled:        p.clientHealth.Throttled,
			Sessions:               sessionSnaps,
		}
		web.SummarizeSessions(&snap)

		state := "down"
		if up {
			if schedulableSessions > 0 {
				if demotedFallbackTier == 0 || p.priority < demotedFallbackTier {
					demotedFallbackTier = p.priority
				}
				if !p.demoted {
					if nonDemotedFallbackTier == 0 || p.priority < nonDemotedFallbackTier {
						nonDemotedFallbackTier = p.priority
					}
				}
			}
			if !p.demoted && schedulableHealthy > 0 {
				state = "up"
				if healthyTier == 0 || p.priority < healthyTier {
					healthyTier = p.priority
				}
			} else {
				state = "degraded"
			}
		} else if p.controlUp || liveSessions > 0 {
			state = "degraded"
		}
		snap.State = state

		snapshots = append(snapshots, snap)
	}

	activeTier := healthyTier
	if activeTier == 0 {
		activeTier = nonDemotedFallbackTier
	}
	if activeTier == 0 {
		activeTier = demotedFallbackTier
	}

	sort.Slice(snapshots, func(i, j int) bool {
		if snapshots[i].Priority != snapshots[j].Priority {
			return snapshots[i].Priority < snapshots[j].Priority
		}
		return snapshots[i].Name < snapshots[j].Name
	})

	return web.PathStatusReport{
		Role:               "server",
		ActivePriorityTier: activeTier,
		Paths:              snapshots,
	}
}

func (sc *pathScheduler) closeAll() {
	sc.mu.Lock()
	sc.closed = true
	var conns []*websocket.Conn
	var cancels []context.CancelFunc
	var sessions []*trackedSession

	for _, p := range sc.paths {
		if p.controlCancel != nil {
			cancels = append(cancels, p.controlCancel)
			p.controlCancel = nil
		}
		if p.controlConn != nil {
			conns = append(conns, p.controlConn)
			p.controlConn = nil
		}
		p.reqNewConnChan = nil
		p.pathStateChan = nil
		p.controlUp = false
		for _, ts := range p.sessions {
			ts.closed.Store(true)
			sessions = append(sessions, ts)
		}
		p.sessions = nil
	}
	sc.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	for _, conn := range conns {
		utils.ForceClose(conn.NetConn(), conn)
	}
	for _, ts := range sessions {
		ts.forceClose()
	}
}
