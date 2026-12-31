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
	pathName          string
	clientID          string
	epoch             uint64
	rawConn           net.Conn
	session           *smux.Session
	activeStreams     atomic.Int32
	lastIdleNs        atomic.Int64
	maxStreams        int32
	closed            atomic.Bool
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
	name            string
	priority        int
	weight          int
	basePool        int
	clientID        string
	epoch           uint64
	controlConn     *websocket.Conn
	controlCancel   context.CancelFunc
	reqNewConnChan  chan struct{}
	controlUp       bool
	lastHeartbeat   time.Time
	lastRTTMs       float64
	ewmaRTTMs       float64
	hasRTT          bool
	lastScaleReq    time.Time
	sessions        []*trackedSession
	sessionRR       uint64
	totalStreams    atomic.Uint64
	openErrors      atomic.Uint64
	heartbeatErrors atomic.Uint64
	stalledStreams  atomic.Uint64
	stallEvictions  atomic.Uint64
	tcpEvictions    atomic.Uint64
}

type schedulerOptions struct {
	scaleCooldown         time.Duration
	stallCooldown         time.Duration
	maxStallsBeforeEvict  int
	tcpDegradedEvictTicks int
	tcpProbe              func(net.Conn) network.TCPHealthInfo
	onChange              func()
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
	tcpProbe              func(net.Conn) network.TCPHealthInfo
	capacityCh            chan struct{}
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
	return &pathScheduler{
		paths:                 make(map[string]*serverPathState),
		scaleCooldown:         opts.scaleCooldown,
		stallCooldown:         opts.stallCooldown,
		maxStallsBeforeEvict:  int32(opts.maxStallsBeforeEvict),
		tcpDegradedEvictTicks: int32(opts.tcpDegradedEvictTicks),
		tcpProbe:              opts.tcpProbe,
		capacityCh:            make(chan struct{}, 1),
		onChange:              opts.onChange,
	}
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
		}
		sc.paths[name] = p
	}
	return p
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
	oldConn *websocket.Conn,
	oldCancel context.CancelFunc,
	staleSessions []*trackedSession,
) {
	sc.mu.Lock()
	defer sc.mu.Unlock()

	if sc.closed {
		return false, nil, nil, nil, nil, nil
	}

	p := sc.getOrCreateLocked(name, priority, weight, basePool)

	// Reject strictly older epochs from the same client process.
	if clientID != "" && p.clientID == clientID && epoch > 0 && p.epoch > 0 && epoch < p.epoch {
		return false, nil, nil, nil, nil, nil
	}

	oldConn = p.controlConn
	oldCancel = p.controlCancel

	clientChanged := clientID != "" && p.clientID != "" && p.clientID != clientID
	epochChanged := epoch > 0 && p.epoch > 0 && epoch != p.epoch
	if clientChanged || epochChanged {
		kept := p.sessions[:0]
		for _, ts := range p.sessions {
			matchesClient := clientID == "" || ts.clientID == clientID
			matchesEpoch := epoch == 0 || ts.epoch == epoch
			if !matchesClient || !matchesEpoch {
				ts.closed.Store(true)
				staleSessions = append(staleSessions, ts)
			} else {
				kept = append(kept, ts)
			}
		}
		p.sessions = kept
	}

	if priority > 0 {
		p.priority = priority
	}
	if weight > 0 {
		p.weight = weight
	}
	if basePool > 0 {
		p.basePool = basePool
	}
	if clientID != "" {
		p.clientID = clientID
	}
	if epoch > 0 {
		p.epoch = epoch
	}

	reqCh = make(chan struct{}, 64)
	p.controlConn = conn
	p.controlCancel = cancel
	p.reqNewConnChan = reqCh
	p.controlUp = true

	sc.notifyCapacity()
	return true, p, reqCh, oldConn, oldCancel, staleSessions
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
	state.controlUp = false

	if !evictSessions || len(state.sessions) == 0 {
		return nil
	}
	evicted := state.sessions
	state.sessions = nil
	for _, ts := range evicted {
		ts.closed.Store(true)
	}
	return evicted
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

func (sc *pathScheduler) addSession(
	name, clientID string,
	epoch uint64,
	priority, weight, basePool int,
	rawConn net.Conn,
	sess *smux.Session,
	maxStreams int,
) *trackedSession {
	if maxStreams < 1 {
		maxStreams = 1
	}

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
		if priority > 0 {
			p.priority = priority
		}
		if weight > 0 {
			p.weight = weight
		}
		if basePool > 0 {
			p.basePool = basePool
		}
		if clientID != "" {
			p.clientID = clientID
		}
		if epoch > 0 {
			p.epoch = epoch
		}
	}

	sc.nextSessionID++
	ts := &trackedSession{
		id:         sc.nextSessionID,
		pathName:   p.name,
		clientID:   clientID,
		epoch:      epoch,
		rawConn:    rawConn,
		session:    sess,
		maxStreams: int32(maxStreams),
	}
	ts.lastIdleNs.Store(time.Now().UnixNano())
	p.sessions = append(p.sessions, ts)
	sc.mu.Unlock()

	sc.notifyCapacity()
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

// markSessionFailed evicts a session that failed OpenStream/SendBinaryString
// and forces its underlying connection closed without ratcheting desiredPool
// via SG_Chan (the client automatically replenishes closed baseline sessions).
func (sc *pathScheduler) markSessionFailed(ts *trackedSession) {
	if ts == nil {
		return
	}
	ts.closed.Store(true)

	sc.mu.Lock()
	if p, ok := sc.paths[ts.pathName]; ok {
		p.openErrors.Add(1)
	}
	sc.removeSessionLocked(ts)
	sc.mu.Unlock()

	go ts.forceClose()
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
			if len(p.sessions) == 0 {
				sc.maybeQueueScaleLocked(p, now, &scaleTargets)
			}
		}
		ts.stallOpActive.Add(-1)
		ts.healthMu.Unlock()
		sc.mu.Unlock()
		go ts.forceClose()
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

	now := time.Now()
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

		evictedFromPath := false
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
					evictedFromPath = true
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
				evictedFromPath = true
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
		if evictedFromPath && len(p.sessions) == 0 {
			sc.maybeQueueScaleLocked(p, now, &scaleTargets)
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

// decaySurplusSessions safely drains and closes at most one idle surplus
// session per path when a path has scaled above its baseline pool and has
// been idle for at least idleThreshold. Because removal happens under sc.mu
// while activeStreams == 0, acquireSession can never race a closing session.
func (sc *pathScheduler) decaySurplusSessions(idleThreshold time.Duration) int {
	if idleThreshold <= 0 {
		return 0
	}
	now := time.Now()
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
		if !p.lastScaleReq.IsZero() && now.Sub(p.lastScaleReq) < idleThreshold {
			continue
		}
		victimIdx := -1
		for i, ts := range p.sessions {
			if ts.activeStreams.Load() == 0 && now.Sub(time.Unix(0, ts.lastIdleNs.Load())) >= idleThreshold {
				if victimIdx == -1 || ts.isPenalized(nowNs) {
					victimIdx = i
					if ts.isPenalized(nowNs) {
						break
					}
				}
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
	pathActive int32,
	pathMax int32,
) {
	n := len(p.sessions)
	if n == 0 {
		return nil, -1, false, 0, 0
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
		active := ts.activeStreams.Load()
		pathActive += active
		pathMax += ts.maxStreams

		if active >= ts.maxStreams {
			continue
		}

		if !ts.isPenalized(nowNs) {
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
		return best, bestIdx, true, pathActive, pathMax
	}
	return bestFallback, bestFallbackIdx, false, pathActive, pathMax
}

// acquireSession selects a live session from the highest-priority (lowest priority number)
// healthy tier with available stream capacity, skipping any paths in excludePaths.
// Within each path, sessions are selected via round-robin across non-penalized
// sessions (falling back to the least-penalized session if all are degraded).
// When a higher-priority tier is saturated, it queues scale-up requests on that tier and
// (when spillover is true) spills over to the next healthy priority tier.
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

	now := time.Now()
	nowNs := now.UnixNano()
	var scaleTargets []chan struct{}

	for _, prio := range tiers {
		candidates := tiersMap[prio]
		// Sort deterministically by name so round-robin tie-breaking is stable.
		sort.Slice(candidates, func(i, j int) bool {
			return candidates[i].name < candidates[j].name
		})

		type pathChoice struct {
			path          *serverPathState
			bestSession   *trackedSession
			bestIdx       int
			healthy       bool
			activeStreams int32
			maxStreams    int32
			loadRatio     float64
		}

		var available []pathChoice
		for _, p := range candidates {
			bestSess, bestIdx, healthy, pathActive, pathMax := sc.selectSessionLocked(p, nowNs)
			if bestSess != nil {
				w := p.weight
				if w < 1 {
					w = 1
				}
				available = append(available, pathChoice{
					path:          p,
					bestSession:   bestSess,
					bestIdx:       bestIdx,
					healthy:       healthy,
					activeStreams: pathActive,
					maxStreams:    pathMax,
					loadRatio:     float64(pathActive) / float64(w),
				})
			}
		}

		if len(available) > 0 {
			pool := available
			hasHealthyPath := false
			for _, c := range available {
				if c.healthy {
					hasHealthyPath = true
					break
				}
			}
			if hasHealthyPath {
				healthyOnly := make([]pathChoice, 0, len(available))
				for _, c := range available {
					if c.healthy {
						healthyOnly = append(healthyOnly, c)
					}
				}
				pool = healthyOnly
			}

			// Pick minimum weighted load; rotate start index with rrCounter on ties.
			startIdx := int(sc.rrCounter % uint64(len(pool)))
			chosen := pool[startIdx]
			for offset := 1; offset < len(pool); offset++ {
				cand := pool[(startIdx+offset)%len(pool)]
				if cand.loadRatio+1e-9 < chosen.loadRatio {
					chosen = cand
				}
			}
			sc.rrCounter++
			chosen.path.sessionRR = uint64((chosen.bestIdx + 1) % len(chosen.path.sessions))

			chosen.bestSession.activeStreams.Add(1)
			chosen.bestSession.lastIdleNs.Store(nowNs)
			newActive := chosen.activeStreams + 1
			if !chosen.healthy || newActive >= chosen.maxStreams || newActive*4 >= chosen.maxStreams*3 {
				sc.maybeQueueScaleLocked(chosen.path, now, &scaleTargets)
			}
			return chosen.bestSession, scaleTargets, acquireOK
		}

		// Every live path in this tier is saturated: ask all of them to scale up.
		for _, p := range candidates {
			sc.maybeQueueScaleLocked(p, now, &scaleTargets)
		}
		if !spillover {
			return nil, scaleTargets, acquireSaturated
		}
	}

	return nil, scaleTargets, acquireSaturated
}

func (sc *pathScheduler) snapshot() web.PathStatusReport {
	now := time.Now()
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
			sessions:        sessCopy,
		})
	}
	sc.mu.Unlock()

	snapshots := make([]web.PathSnapshot, 0, len(captured))
	activeTier := 0

	for _, p := range captured {
		var activeStreams, maxStreams int32
		sessionSnaps := make([]web.SessionSnapshot, 0, len(p.sessions))

		for _, ts := range p.sessions {
			active := ts.activeStreams.Load()
			activeStreams += active
			maxStreams += ts.maxStreams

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

		state := "down"
		if up {
			state = "up"
			if activeTier == 0 || p.priority < activeTier {
				activeTier = p.priority
			}
		} else if p.controlUp || liveSessions > 0 {
			state = "degraded"
		}

		var hbAgeMs int64 = -1
		if !p.lastHeartbeat.IsZero() {
			hbAgeMs = now.Sub(p.lastHeartbeat).Milliseconds()
			if hbAgeMs < 0 {
				hbAgeMs = 0
			}
		}

		snap := web.PathSnapshot{
			Name:               p.name,
			Priority:           p.priority,
			Weight:             p.weight,
			State:              state,
			Up:                 up,
			ControlUp:          p.controlUp,
			ActiveSessions:     liveSessions,
			TargetPool:         p.basePool,
			ActiveStreams:      int(activeStreams),
			MaxStreams:         int(maxStreams),
			HasRTT:             p.hasRTT,
			LastRTTMs:          p.lastRTTMs,
			EWMARTTMs:          p.ewmaRTTMs,
			LastHeartbeatAgeMs: hbAgeMs,
			TotalStreams:       p.totalStreams,
			OpenErrors:         p.openErrors,
			HeartbeatErrors:    p.heartbeatErrors,
			StalledStreams:     p.stalledStreams,
			StallEvictions:     p.stallEvictions,
			TCPEvictions:       p.tcpEvictions,
			Sessions:           sessionSnaps,
		}
		web.SummarizeSessions(&snap)
		snapshots = append(snapshots, snap)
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
