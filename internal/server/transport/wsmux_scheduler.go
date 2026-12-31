package transport

import (
	"context"
	"math"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/musix/backhaul/internal/utils"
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
	id            uint64
	pathName      string
	clientID      string
	epoch         uint64
	rawConn       net.Conn
	session       *smux.Session
	activeStreams atomic.Int32
	lastIdleNs    atomic.Int64
	maxStreams    int32
	closed        atomic.Bool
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
	totalStreams    atomic.Uint64
	openErrors      atomic.Uint64
	heartbeatErrors atomic.Uint64
}

type pathScheduler struct {
	mu            sync.Mutex
	closed        bool
	paths         map[string]*serverPathState
	nextSessionID uint64
	rrCounter     uint64
	scaleCooldown time.Duration
	capacityCh    chan struct{}
	onChange      func()
}

func newPathScheduler(scaleCooldown time.Duration, onChange func()) *pathScheduler {
	if scaleCooldown <= 0 {
		scaleCooldown = 250 * time.Millisecond
	}
	return &pathScheduler{
		paths:         make(map[string]*serverPathState),
		scaleCooldown: scaleCooldown,
		capacityCh:    make(chan struct{}, 1),
		onChange:      onChange,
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

func (sc *pathScheduler) removeSession(ts *trackedSession) {
	if ts == nil {
		return
	}
	ts.closed.Store(true)

	removed := false
	sc.mu.Lock()
	if p, ok := sc.paths[ts.pathName]; ok {
		for i, cur := range p.sessions {
			if cur == ts {
				p.sessions = append(p.sessions[:i], p.sessions[i+1:]...)
				removed = true
				break
			}
		}
	}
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
		for i, cur := range p.sessions {
			if cur == ts {
				p.sessions = append(p.sessions[:i], p.sessions[i+1:]...)
				break
			}
		}
	}
	sc.mu.Unlock()

	go ts.forceClose()
	sc.fireOnChange()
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
		for i, ts := range p.sessions {
			if ts.activeStreams.Load() == 0 && now.Sub(time.Unix(0, ts.lastIdleNs.Load())) >= idleThreshold {
				ts.closed.Store(true)
				p.sessions = append(p.sessions[:i], p.sessions[i+1:]...)
				victims = append(victims, ts)
				break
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

// acquireSession selects a live session from the highest-priority (lowest priority number)
// healthy tier with available stream capacity, skipping any paths in excludePaths.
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
			activeStreams int32
			maxStreams    int32
			loadRatio     float64
		}

		var available []pathChoice
		for _, p := range candidates {
			var pathActive, pathMax int32
			var bestSess *trackedSession
			var bestSessLoad int32 = math.MaxInt32

			for _, ts := range p.sessions {
				active := ts.activeStreams.Load()
				pathActive += active
				pathMax += ts.maxStreams
				if active < ts.maxStreams && active < bestSessLoad {
					bestSess = ts
					bestSessLoad = active
				}
			}

			if bestSess != nil {
				w := p.weight
				if w < 1 {
					w = 1
				}
				available = append(available, pathChoice{
					path:          p,
					bestSession:   bestSess,
					activeStreams: pathActive,
					maxStreams:    pathMax,
					loadRatio:     float64(pathActive) / float64(w),
				})
			}
		}

		if len(available) > 0 {
			// Pick minimum weighted load; rotate start index with rrCounter on ties.
			startIdx := int(sc.rrCounter % uint64(len(available)))
			chosen := available[startIdx]
			for offset := 1; offset < len(available); offset++ {
				cand := available[(startIdx+offset)%len(available)]
				if cand.loadRatio+1e-9 < chosen.loadRatio {
					chosen = cand
				}
			}
			sc.rrCounter++

			chosen.bestSession.activeStreams.Add(1)
			chosen.bestSession.lastIdleNs.Store(now.UnixNano())
			newActive := chosen.activeStreams + 1
			if newActive >= chosen.maxStreams || newActive*4 >= chosen.maxStreams*3 {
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
	sc.mu.Lock()
	sc.pruneClosedLocked()

	snapshots := make([]web.PathSnapshot, 0, len(sc.paths))
	activeTier := 0

	for _, p := range sc.paths {
		var activeStreams, maxStreams int32
		for _, ts := range p.sessions {
			activeStreams += ts.activeStreams.Load()
			maxStreams += ts.maxStreams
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

		snapshots = append(snapshots, web.PathSnapshot{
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
			TotalStreams:       p.totalStreams.Load(),
			OpenErrors:         p.openErrors.Load(),
			HeartbeatErrors:    p.heartbeatErrors.Load(),
		})
	}
	sc.mu.Unlock()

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
