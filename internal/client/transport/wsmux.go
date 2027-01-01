package transport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/musix/backhaul/config"
	"github.com/musix/backhaul/internal/utils"
	"github.com/musix/backhaul/internal/utils/handlers"
	"github.com/musix/backhaul/internal/utils/network"
	"github.com/musix/backhaul/internal/web"
	"github.com/xtaci/smux"

	"github.com/gorilla/websocket"
	"github.com/sirupsen/logrus"
)

type WsMuxTransport struct {
	config                *WsMuxConfig
	smuxConfig            *smux.Config
	parentctx             context.Context
	ctx                   context.Context
	cancel                context.CancelFunc
	logger                *logrus.Logger
	usageMonitor          *web.Usage
	clientID              string
	workers               []*clientPathWorker
	nextSessionID         atomic.Uint64
	tcpProbe              func(net.Conn) network.TCPHealthInfo
	nowFn                 func() time.Time
	tcpDegradedEvictTicks int32
}

type WsMuxConfig struct {
	RemoteAddr          string
	Token               string
	SnifferLog          string
	TunnelStatus        string
	Nodelay             bool
	Sniffer             bool
	KeepAlive           time.Duration
	RetryInterval       time.Duration
	MaxRetryInterval    time.Duration
	DialTimeOut         time.Duration
	ReplenishInterval   time.Duration
	HealthProbeInterval time.Duration
	EvictWindow         time.Duration
	EvictBackoffBase    time.Duration
	EvictBackoffMax     time.Duration
	ProbeStreamTimeout  time.Duration
	TCPProbe            func(net.Conn) network.TCPHealthInfo
	MuxVersion          int
	MaxFrameSize        int
	MaxReceiveBuffer    int
	MaxStreamBuffer     int
	ConnPoolSize        int
	WebPort             int
	WebAddr             string
	Mode                config.TransportType
	AggressivePool      bool
	EdgeIP              string
	BindIface           string
	Paths               []config.ClientPathConfig
}

type clientSessionEntry struct {
	id               uint64
	session          *smux.Session
	rawConn          net.Conn
	wsConn           *websocket.Conn
	activeStreams    atomic.Int32
	closed           atomic.Bool
	tcpDegraded      atomic.Bool
	tcpDegradedTicks atomic.Int32
	lastTCPInfo      atomic.Pointer[network.TCPHealthInfo]
}

func (e *clientSessionEntry) forceClose() {
	e.closed.Store(true)
	utils.ForceClose(e.rawConn, e.session)
	if e.wsConn != nil {
		_ = e.wsConn.Close()
	}
}

func (e *clientSessionEntry) forceCloseReset() {
	e.closed.Store(true)
	utils.ForceCloseReset(e.rawConn, e.session)
	if e.wsConn != nil {
		_ = e.wsConn.Close()
	}
}

type pendingEvictEntry struct {
	reason  utils.EvictReason
	sentSeq uint32
	sentAt  time.Time
}

type clientPathWorker struct {
	parent *WsMuxTransport
	path   config.ClientPathConfig

	controlUp         atomic.Bool
	wanTCPInfoCapable atomic.Bool
	activeSessions    atomic.Int32
	dialingSessions   atomic.Int32
	desiredPool       atomic.Int32
	activeStreams     atomic.Int32
	totalStreams      atomic.Uint64
	progressedStreams atomic.Uint64
	dialErrors        atomic.Uint64
	heartbeatErrors   atomic.Uint64
	tcpEvictions      atomic.Uint64
	lastHeartbeatNs   atomic.Int64

	replenishCh chan struct{}
	scaleUpCh   chan struct{}

	controlMu      sync.Mutex
	controlWriteCh chan []byte
	controlCancel  context.CancelFunc

	pendingEvictMu    sync.Mutex
	pendingEvictEpoch uint64
	pendingEvictSeq   uint32
	pendingEvicts     map[uint64]*pendingEvictEntry

	evictThrottle    evictionThrottle
	healthReportMu   sync.Mutex
	hasReportedOnce  bool
	lastHealthSignal utils.PathHealthSignal
	lastHealthSentAt time.Time

	epochMu     sync.Mutex
	epoch       uint64
	epochCtx    context.Context
	epochCancel context.CancelFunc

	dialBackoffMu     sync.Mutex
	dialNextTryAt     time.Time
	dialBackoff       time.Duration
	lastBackoffUpdate time.Time

	sessMu   sync.Mutex
	sessions map[*smux.Session]*clientSessionEntry
}

func generateClientID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("client-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func normalizeClientPaths(cfg *WsMuxConfig) []config.ClientPathConfig {
	if len(cfg.Paths) > 0 {
		out := make([]config.ClientPathConfig, len(cfg.Paths))
		for i, p := range cfg.Paths {
			if p.Name == "" {
				p.Name = fmt.Sprintf("path-%d", i+1)
			}
			if p.RemoteAddr == "" {
				p.RemoteAddr = cfg.RemoteAddr
			}
			if p.Priority <= 0 {
				p.Priority = 1
			}
			if p.Weight <= 0 {
				p.Weight = 1
			}
			if p.ConnectionPool <= 0 {
				if cfg.ConnPoolSize > 0 {
					p.ConnectionPool = cfg.ConnPoolSize
				} else {
					p.ConnectionPool = 1
				}
			}
			if p.MaxPool <= 0 {
				mp := p.ConnectionPool * 4
				if mp < 32 {
					mp = 32
				}
				p.MaxPool = mp
			} else if p.MaxPool < p.ConnectionPool {
				p.MaxPool = p.ConnectionPool
			}
			out[i] = p
		}
		return out
	}

	pool := cfg.ConnPoolSize
	if pool < 1 {
		pool = 1
	}
	maxPool := pool * 4
	if maxPool < 32 {
		maxPool = 32
	}
	return []config.ClientPathConfig{
		{
			Name:           "default",
			RemoteAddr:     cfg.RemoteAddr,
			EdgeIP:         cfg.EdgeIP,
			BindIface:      cfg.BindIface,
			Priority:       1,
			Weight:         1,
			ConnectionPool: pool,
			MaxPool:        maxPool,
		},
	}
}

func NewWSMuxClient(parentCtx context.Context, cfg *WsMuxConfig, logger *logrus.Logger) *WsMuxTransport {
	ctx, cancel := context.WithCancel(parentCtx)

	listenAddr := strings.TrimSpace(cfg.WebAddr)
	if listenAddr == "" && cfg.WebPort > 0 {
		listenAddr = fmt.Sprintf(":%d", cfg.WebPort)
	}

	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = 3 * time.Second
	}
	if cfg.MaxRetryInterval <= 0 {
		cfg.MaxRetryInterval = 30 * time.Second
	}
	if cfg.ReplenishInterval <= 0 {
		cfg.ReplenishInterval = 1 * time.Second
	}
	if cfg.HealthProbeInterval <= 0 {
		cfg.HealthProbeInterval = 2 * time.Second
	}
	if cfg.ProbeStreamTimeout <= 0 {
		cfg.ProbeStreamTimeout = 15 * time.Second
	}
	tcpProbe := cfg.TCPProbe
	if tcpProbe == nil {
		tcpProbe = network.ProbeTCPHealth
	}
	if cfg.MaxFrameSize <= 0 {
		cfg.MaxFrameSize = 32768
	}
	if cfg.MaxReceiveBuffer <= 0 {
		cfg.MaxReceiveBuffer = 4194304
	}
	if cfg.MaxStreamBuffer <= 0 {
		cfg.MaxStreamBuffer = 65536
	}
	if cfg.MuxVersion <= 0 || cfg.MuxVersion > 2 {
		cfg.MuxVersion = 2
	}

	client := &WsMuxTransport{
		smuxConfig: &smux.Config{
			Version:           cfg.MuxVersion,
			KeepAliveInterval: 20 * time.Second,
			KeepAliveTimeout:  40 * time.Second,
			MaxFrameSize:      cfg.MaxFrameSize,
			MaxReceiveBuffer:  cfg.MaxReceiveBuffer,
			MaxStreamBuffer:   cfg.MaxStreamBuffer,
		},
		config:                cfg,
		parentctx:             parentCtx,
		ctx:                   ctx,
		cancel:                cancel,
		logger:                logger,
		usageMonitor:          web.NewDataStore(listenAddr, ctx, cfg.SnifferLog, cfg.Sniffer, &cfg.TunnelStatus, logger),
		clientID:              generateClientID(),
		tcpProbe:              tcpProbe,
		nowFn:                 time.Now,
		tcpDegradedEvictTicks: 3,
	}

	paths := normalizeClientPaths(cfg)
	client.workers = make([]*clientPathWorker, 0, len(paths))
	for _, p := range paths {
		epochCtx, epochCancel := context.WithCancel(ctx)
		w := &clientPathWorker{
			parent:        client,
			path:          p,
			replenishCh:   make(chan struct{}, 1),
			scaleUpCh:     make(chan struct{}, 32),
			evictThrottle: newEvictionThrottle(cfg.EvictWindow, cfg.EvictBackoffBase, cfg.EvictBackoffMax),
			epoch:         1,
			epochCtx:      epochCtx,
			epochCancel:   epochCancel,
			sessions:      make(map[*smux.Session]*clientSessionEntry),
		}
		w.desiredPool.Store(int32(p.ConnectionPool))
		client.workers = append(client.workers, w)
	}

	client.usageMonitor.SetPathStatusProvider(client.PathStatus)
	return client
}

// UsageMonitor returns the HTTP monitoring store (used by /api/paths and /metrics).
func (c *WsMuxTransport) UsageMonitor() *web.Usage {
	return c.usageMonitor
}

func (c *WsMuxTransport) Start() {
	listenAddr := strings.TrimSpace(c.config.WebAddr)
	if listenAddr == "" && c.config.WebPort > 0 {
		listenAddr = fmt.Sprintf(":%d", c.config.WebPort)
	}
	if listenAddr != "" {
		go c.usageMonitor.Monitor()
	}

	c.updateTunnelStatus()

	go c.runHealthProbeLoop()

	for _, w := range c.workers {
		go w.run()
	}
}

func (c *WsMuxTransport) runHealthProbeLoop() {
	ticker := time.NewTicker(c.config.HealthProbeInterval)
	defer ticker.Stop()

	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.probeSessionsHealth()
		}
	}
}

type clientEvictedSession struct {
	sessionID uint64
	pathName  string
	level     network.TCPHealthLevel
	info      network.TCPHealthInfo
}

func clampUint16(v int) uint16 {
	if v <= 0 {
		return 0
	}
	if v > math.MaxUint16 {
		return math.MaxUint16
	}
	return uint16(v)
}

func (c *WsMuxTransport) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

// probeSessionsHealth inspects live WAN tunnel sockets via TCP_INFO on Linux
// (no-op elsewhere), updating cached snapshots, conservatively evicting
// severely wedged sockets or persistently degraded outliers when healthy
// sibling sessions exist, throttling replenishment during eviction storms, and
// reporting eviction/health signals over /channel.
func (c *WsMuxTransport) probeSessionsHealth() []clientEvictedSession {
	if c.tcpProbe == nil {
		return nil
	}

	now := c.now()
	var (
		severeVictims   []*clientSessionEntry
		degradedVictims []*clientSessionEntry
		evicted         []clientEvictedSession
	)

	for _, w := range c.workers {
		w.flushPendingEvicts()

		w.sessMu.Lock()
		live := make([]*clientSessionEntry, 0, len(w.sessions))
		for _, entry := range w.sessions {
			if entry.closed.Load() {
				continue
			}
			live = append(live, entry)
		}
		w.sessMu.Unlock()

		if len(live) == 0 {
			if w.controlUp.Load() && w.evictThrottle.isThrottled() {
				w.maybeReportPathHealth(now, utils.PathHealthSignal{
					ActiveSessions:    0,
					HealthySessions:   0,
					DegradedSessions:  0,
					RecentEvictions:   clampUint16(w.evictThrottle.recentCount(now)),
					TotalTCPEvictions: w.tcpEvictions.Load(),
					HasWANInfo:        true,
					Throttled:         true,
				}, false)
			}
			continue
		}

		type outcome struct {
			info  network.TCPHealthInfo
			level network.TCPHealthLevel
		}
		outcomes := make(map[*clientSessionEntry]outcome, len(live))
		hasWANInfo := false
		for _, entry := range live {
			if entry.closed.Load() {
				continue
			}
			info := c.tcpProbe(entry.rawConn)
			if !info.Supported {
				continue
			}
			if !info.Loopback {
				hasWANInfo = true
				w.wanTCPInfoCapable.Store(true)
			}
			infoCopy := info
			entry.lastTCPInfo.Store(&infoCopy)
			outcomes[entry] = outcome{
				info:  info,
				level: network.ClassifyTCPHealth(info),
			}
		}
		if len(outcomes) == 0 {
			continue
		}

		healthyCount := 0
		for _, entry := range live {
			if entry.closed.Load() {
				continue
			}
			if out, ok := outcomes[entry]; ok && out.level == network.TCPHealthHealthy {
				healthyCount++
			}
		}

		var (
			workerVictims       []*clientSessionEntry
			severeEvictedIDs    []uint64
			degradedEvictedIDs  []uint64
			degradedRemainCount int
		)
		for _, entry := range live {
			out, ok := outcomes[entry]
			if !ok {
				continue
			}

			switch out.level {
			case network.TCPHealthHealthy:
				entry.tcpDegraded.Store(false)
				entry.tcpDegradedTicks.Store(0)

			case network.TCPHealthDegraded:
				entry.tcpDegraded.Store(true)
				ticks := entry.tcpDegradedTicks.Add(1)
				if ticks >= c.tcpDegradedEvictTicks && healthyCount > 0 {
					if entry.closed.CompareAndSwap(false, true) {
						w.tcpEvictions.Add(1)
						workerVictims = append(workerVictims, entry)
						degradedVictims = append(degradedVictims, entry)
						degradedEvictedIDs = append(degradedEvictedIDs, entry.id)
						evicted = append(evicted, clientEvictedSession{
							sessionID: entry.id,
							pathName:  w.path.Name,
							level:     out.level,
							info:      out.info,
						})
					}
				} else {
					degradedRemainCount++
				}

			case network.TCPHealthSevere:
				entry.tcpDegraded.Store(true)
				if entry.closed.CompareAndSwap(false, true) {
					w.tcpEvictions.Add(1)
					workerVictims = append(workerVictims, entry)
					severeVictims = append(severeVictims, entry)
					severeEvictedIDs = append(severeEvictedIDs, entry.id)
					evicted = append(evicted, clientEvictedSession{
						sessionID: entry.id,
						pathName:  w.path.Name,
						level:     out.level,
						info:      out.info,
					})
				}
			}
		}

		if len(workerVictims) > 0 {
			w.sessMu.Lock()
			for _, v := range workerVictims {
				delete(w.sessions, v.session)
			}
			w.sessMu.Unlock()
		}

		var (
			recentEvictions int
			recovered       bool
		)
		progressedStreams := w.progressedStreams.Load()
		if len(workerVictims) > 0 {
			recentEvictions = w.evictThrottle.recordEvictions(now, len(workerVictims), healthyCount, w.path.ConnectionPool, progressedStreams)
		} else {
			recentEvictions, recovered = w.evictThrottle.maybeRecoverWithTraffic(now, healthyCount, progressedStreams)
			if recovered {
				w.desiredPool.Store(int32(w.path.ConnectionPool))
				w.triggerReplenish()
			}
		}

		curEpoch, _ := w.currentEpoch()
		if len(severeEvictedIDs) > 0 {
			w.enqueueSessionEvicts(curEpoch, utils.EvictReasonTCPSevere, severeEvictedIDs)
		}
		if len(degradedEvictedIDs) > 0 {
			w.enqueueSessionEvicts(curEpoch, utils.EvictReasonTCPDegraded, degradedEvictedIDs)
		}

		activeRemain := len(live) - len(workerVictims)
		if activeRemain < 0 {
			activeRemain = 0
		}
		w.maybeReportPathHealth(now, utils.PathHealthSignal{
			ActiveSessions:    clampUint16(activeRemain),
			HealthySessions:   clampUint16(healthyCount),
			DegradedSessions:  clampUint16(degradedRemainCount),
			RecentEvictions:   clampUint16(recentEvictions),
			TotalTCPEvictions: w.tcpEvictions.Load(),
			HasWANInfo:        hasWANInfo,
			Throttled:         w.evictThrottle.isThrottled(),
		}, len(workerVictims) > 0 || recovered)
	}

	for _, v := range severeVictims {
		go v.forceCloseReset()
	}
	for _, v := range degradedVictims {
		go v.forceClose()
	}
	for _, ev := range evicted {
		if c.logger != nil {
			c.logger.Warnf("path %q: evicting degraded client TCP session #%d (rto=%s, rtt=%s, cwnd=%d, unacked=%d, retrans=%d, total_retrans=%d, lost=%d, backoff=%d, retransmits=%d)",
				ev.pathName, ev.sessionID, ev.info.RTO, ev.info.RTT, ev.info.SndCwnd, ev.info.Unacked, ev.info.Retrans, ev.info.TotalRetrans, ev.info.Lost, ev.info.Backoff, ev.info.Retransmits)
		}
	}
	return evicted
}

func (c *WsMuxTransport) Stop() {
	if c.cancel != nil {
		c.cancel()
	}
}

func (c *WsMuxTransport) updateTunnelStatus() {
	up := 0
	for _, w := range c.workers {
		if w.controlUp.Load() {
			up++
		}
	}
	if up > 0 {
		c.usageMonitor.SetTunnelStatus(fmt.Sprintf("Connected (%s, %d/%d paths)", c.config.Mode, up, len(c.workers)))
	} else {
		c.usageMonitor.SetTunnelStatus(fmt.Sprintf("Disconnected (%s)", c.config.Mode))
	}
}

// PathStatus returns a live status snapshot of all configured client paths.
func (c *WsMuxTransport) PathStatus() web.PathStatusReport {
	now := c.now()
	snapshots := make([]web.PathSnapshot, 0, len(c.workers))
	healthyTier := 0
	fallbackTier := 0

	for _, w := range c.workers {
		controlUp := w.controlUp.Load()

		w.sessMu.Lock()
		live := make([]*clientSessionEntry, 0, len(w.sessions))
		for _, entry := range w.sessions {
			if entry.closed.Load() {
				continue
			}
			live = append(live, entry)
		}
		w.sessMu.Unlock()

		sessionSnaps := make([]web.SessionSnapshot, 0, len(live))
		for _, entry := range live {
			info := entry.lastTCPInfo.Load()
			if info == nil && c.tcpProbe != nil && !entry.closed.Load() {
				probed := c.tcpProbe(entry.rawConn)
				if probed.Supported {
					info = &probed
					entry.lastTCPInfo.Store(info)
				}
			}

			health := "healthy"
			tcpDeg := entry.tcpDegraded.Load()
			if tcpDeg {
				health = "degraded"
			}

			ss := web.SessionSnapshot{
				ID:            entry.id,
				ActiveStreams: int(entry.activeStreams.Load()),
				Health:        health,
				TCPDegraded:   tcpDeg,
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

		sessions := len(sessionSnaps)
		up := controlUp && sessions > 0
		throttled := w.evictThrottle.isThrottled()

		var hbAgeMs int64 = -1
		if lastNs := w.lastHeartbeatNs.Load(); lastNs > 0 {
			hbAgeMs = now.Sub(time.Unix(0, lastNs)).Milliseconds()
			if hbAgeMs < 0 {
				hbAgeMs = 0
			}
		}

		snap := web.PathSnapshot{
			Name:               w.path.Name,
			Priority:           w.path.Priority,
			Weight:             w.path.Weight,
			RemoteAddr:         w.path.RemoteAddr,
			EdgeIP:             w.path.EdgeIP,
			BindIface:          w.path.BindIface,
			Up:                 up,
			ControlUp:          controlUp,
			ActiveSessions:     sessions,
			TargetPool:         int(w.desiredPool.Load()),
			ActiveStreams:      int(w.activeStreams.Load()),
			LastHeartbeatAgeMs: hbAgeMs,
			TotalStreams:       w.totalStreams.Load(),
			DialErrors:         w.dialErrors.Load(),
			HeartbeatErrors:    w.heartbeatErrors.Load(),
			TCPEvictions:       w.tcpEvictions.Load(),
			ClientThrottled:    throttled,
			Sessions:           sessionSnaps,
		}
		web.SummarizeSessions(&snap)

		state := "down"
		if up {
			if fallbackTier == 0 || w.path.Priority < fallbackTier {
				fallbackTier = w.path.Priority
			}
			if !throttled && snap.HealthySessions > 0 {
				state = "up"
				if healthyTier == 0 || w.path.Priority < healthyTier {
					healthyTier = w.path.Priority
				}
			} else {
				state = "degraded"
			}
		} else if controlUp || sessions > 0 {
			state = "degraded"
		}
		snap.State = state
		snapshots = append(snapshots, snap)
	}

	activeTier := healthyTier
	if activeTier == 0 {
		activeTier = fallbackTier
	}

	sort.Slice(snapshots, func(i, j int) bool {
		if snapshots[i].Priority != snapshots[j].Priority {
			return snapshots[i].Priority < snapshots[j].Priority
		}
		return snapshots[i].Name < snapshots[j].Name
	})

	return web.PathStatusReport{
		Role:               "client",
		ActivePriorityTier: activeTier,
		Paths:              snapshots,
	}
}

func (w *clientPathWorker) currentEpoch() (uint64, context.Context) {
	w.epochMu.Lock()
	defer w.epochMu.Unlock()
	return w.epoch, w.epochCtx
}

// advanceEpoch cancels any in-flight session dials belonging to the previous
// epoch and increments the path epoch so the server evicts zombie sessions on
// fast same-clientID reconnects.
func (w *clientPathWorker) advanceEpoch() uint64 {
	w.epochMu.Lock()
	oldCancel := w.epochCancel
	w.epoch++
	newEpoch := w.epoch
	w.epochCtx, w.epochCancel = context.WithCancel(w.parent.ctx)
	w.epochMu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}
	return newEpoch
}

func (w *clientPathWorker) headers(epoch uint64, sessionID uint64) http.Header {
	h := http.Header{}
	h.Set(utils.HeaderClientID, w.parent.clientID)
	h.Set(utils.HeaderPathName, w.path.Name)
	h.Set(utils.HeaderPathPriority, strconv.Itoa(w.path.Priority))
	h.Set(utils.HeaderPathWeight, strconv.Itoa(w.path.Weight))
	h.Set(utils.HeaderPathBasePool, strconv.Itoa(w.path.ConnectionPool))
	h.Set(utils.HeaderPathMaxPool, strconv.Itoa(w.path.MaxPool))
	h.Set(utils.HeaderPathEpoch, strconv.FormatUint(epoch, 10))
	if sessionID > 0 {
		h.Set(utils.HeaderSessionID, strconv.FormatUint(sessionID, 10))
	}
	return h
}

func (w *clientPathWorker) setControlSession(ch chan []byte, cancel context.CancelFunc) {
	w.controlMu.Lock()
	w.controlWriteCh = ch
	w.controlCancel = cancel
	w.controlMu.Unlock()
}

func (w *clientPathWorker) setControlWriteChan(ch chan []byte) {
	w.controlMu.Lock()
	w.controlWriteCh = ch
	w.controlMu.Unlock()
}

func (w *clientPathWorker) hasIdleSession() bool {
	w.sessMu.Lock()
	defer w.sessMu.Unlock()
	for _, entry := range w.sessions {
		if !entry.closed.Load() && entry.activeStreams.Load() == 0 {
			return true
		}
	}
	return false
}

func (w *clientPathWorker) sendControlFrame(payload []byte) bool {
	w.controlMu.Lock()
	ch := w.controlWriteCh
	w.controlMu.Unlock()
	if ch == nil {
		return false
	}
	select {
	case ch <- payload:
		return true
	default:
		return false
	}
}

func evictReasonPriority(r utils.EvictReason) int {
	switch r {
	case utils.EvictReasonTCPSevere:
		return 3
	case utils.EvictReasonTCPDegraded:
		return 2
	case utils.EvictReasonClosed:
		return 1
	default:
		return 0
	}
}

// enqueueSessionEvicts records session IDs scoped to epoch and attempts immediate
// chunked delivery over /channel, retaining entries until the server acknowledges
// their batch sequence via SG_SessionEvictAck. Stale-epoch calls are ignored, and
// queue overflow above maxPendingEvicts triggers full epoch reconciliation so no
// server-side zombie can ever escape silently.
func (w *clientPathWorker) enqueueSessionEvicts(epoch uint64, reason utils.EvictReason, ids []uint64) {
	if len(ids) == 0 {
		return
	}
	const maxPendingEvicts = 1024

	curEpoch, _ := w.currentEpoch()
	overflow := false

	w.pendingEvictMu.Lock()
	if epoch < curEpoch || epoch < w.pendingEvictEpoch {
		w.pendingEvictMu.Unlock()
		return
	}
	if epoch > w.pendingEvictEpoch {
		w.pendingEvictEpoch = epoch
		w.pendingEvicts = nil
	}
	if w.pendingEvicts == nil {
		w.pendingEvicts = make(map[uint64]*pendingEvictEntry, len(ids))
	}
	for _, id := range ids {
		if id == 0 {
			continue
		}
		if prev, exists := w.pendingEvicts[id]; exists {
			if evictReasonPriority(reason) > evictReasonPriority(prev.reason) {
				prev.reason = reason
				prev.sentSeq = 0 // resend upgraded severity
				prev.sentAt = time.Time{}
			}
			continue
		}
		if len(w.pendingEvicts) >= maxPendingEvicts {
			overflow = true
			break
		}
		w.pendingEvicts[id] = &pendingEvictEntry{reason: reason}
	}
	w.pendingEvictMu.Unlock()

	if overflow {
		w.reconcileEvictOverflow(epoch)
		return
	}
	w.flushPendingEvicts()
}

// reconcileEvictOverflow forces a clean epoch bump and control reconnect when
// unacknowledged evictions exceed maxPendingEvicts so the server atomically
// drops every session from the old epoch instead of leaking unnotified zombies.
func (w *clientPathWorker) reconcileEvictOverflow(overflowEpoch uint64) {
	curEpoch, _ := w.currentEpoch()
	if overflowEpoch < curEpoch {
		return
	}
	newEpoch := w.advanceEpoch()
	w.pendingEvictMu.Lock()
	if newEpoch > w.pendingEvictEpoch {
		w.pendingEvictEpoch = newEpoch
		w.pendingEvicts = nil
	}
	w.pendingEvictMu.Unlock()

	w.closeAllSessions()
	w.controlMu.Lock()
	cancel := w.controlCancel
	w.controlMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (w *clientPathWorker) resetInFlightEvicts() {
	w.pendingEvictMu.Lock()
	for _, e := range w.pendingEvicts {
		e.sentSeq = 0
		e.sentAt = time.Time{}
	}
	w.pendingEvictMu.Unlock()
}

func (w *clientPathWorker) ackSessionEvictBatch(seq uint32) {
	if seq == 0 {
		return
	}
	w.pendingEvictMu.Lock()
	for id, e := range w.pendingEvicts {
		if e.sentSeq == seq {
			delete(w.pendingEvicts, id)
		}
	}
	w.pendingEvictMu.Unlock()
}

// flushPendingEvicts sends unsent or timed-out pending SG_SessionEvict entries
// in chunks of at most MaxSessionEvictBatch. Entries stay queued until the
// server acknowledges their batch sequence via SG_SessionEvictAck.
func (w *clientPathWorker) flushPendingEvicts() {
	const evictRetryInterval = 5 * time.Second
	curEpoch, _ := w.currentEpoch()
	now := w.parent.now()

	w.pendingEvictMu.Lock()
	if len(w.pendingEvicts) == 0 {
		w.pendingEvictMu.Unlock()
		return
	}
	if w.pendingEvictEpoch < curEpoch {
		// Server evicts all previous-epoch sessions on epoch bump.
		w.pendingEvicts = nil
		w.pendingEvictEpoch = curEpoch
		w.pendingEvictMu.Unlock()
		return
	}
	byReason := make(map[utils.EvictReason][]uint64)
	for id, e := range w.pendingEvicts {
		if e.sentSeq == 0 || now.Sub(e.sentAt) >= evictRetryInterval {
			byReason[e.reason] = append(byReason[e.reason], id)
		}
	}
	w.pendingEvictMu.Unlock()

	reasons := []utils.EvictReason{
		utils.EvictReasonTCPSevere,
		utils.EvictReasonTCPDegraded,
		utils.EvictReasonClosed,
	}
	for _, r := range reasons {
		ids := byReason[r]
		if len(ids) == 0 {
			continue
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		for start := 0; start < len(ids); start += utils.MaxSessionEvictBatch {
			end := start + utils.MaxSessionEvictBatch
			if end > len(ids) {
				end = len(ids)
			}
			batch := ids[start:end]

			w.pendingEvictMu.Lock()
			w.pendingEvictSeq++
			if w.pendingEvictSeq == 0 {
				w.pendingEvictSeq = 1
			}
			seq := w.pendingEvictSeq
			w.pendingEvictMu.Unlock()

			if !w.sendControlFrame(utils.EncodeSessionEvict(r, seq, batch)) {
				return
			}
			w.pendingEvictMu.Lock()
			if w.pendingEvictEpoch == curEpoch {
				for _, id := range batch {
					if e, ok := w.pendingEvicts[id]; ok && e.reason == r {
						e.sentSeq = seq
						e.sentAt = now
					}
				}
			}
			w.pendingEvictMu.Unlock()
		}
	}
}

func (w *clientPathWorker) resetHealthReportState() {
	w.healthReportMu.Lock()
	w.hasReportedOnce = false
	w.lastHealthSentAt = time.Time{}
	w.healthReportMu.Unlock()
}

func (w *clientPathWorker) maybeReportPathHealth(now time.Time, sig utils.PathHealthSignal, force bool) bool {
	const periodicRefresh = 10 * time.Second
	w.healthReportMu.Lock()
	shouldSend := force || !w.hasReportedOnce || sig != w.lastHealthSignal || now.Sub(w.lastHealthSentAt) >= periodicRefresh
	w.healthReportMu.Unlock()

	if !shouldSend {
		return false
	}
	if !w.sendControlFrame(utils.EncodePathHealth(sig)) {
		return false
	}
	w.healthReportMu.Lock()
	w.hasReportedOnce = true
	w.lastHealthSignal = sig
	w.lastHealthSentAt = now
	w.healthReportMu.Unlock()
	return true
}

func (w *clientPathWorker) effectiveBasePool() int {
	return w.evictThrottle.effectivePool(w.path.ConnectionPool)
}

func (w *clientPathWorker) onServerPathStateSync(demoted bool) {
	if demoted {
		w.evictThrottle.markServerDemoted()
		w.trimUnusedDesiredPool()
		return
	}
	if w.evictThrottle.clearServerDemoted(w.parent.now()) {
		w.desiredPool.Store(int32(w.path.ConnectionPool))
		w.triggerReplenish()
	}
}

func (w *clientPathWorker) onProbeHealthy() {
	w.evictThrottle.recoverOnHealthyProbe()
	w.desiredPool.Store(int32(w.path.ConnectionPool))
	active := int(w.activeSessions.Load())
	if active < 1 {
		active = 1
	}
	w.maybeReportPathHealth(w.parent.now(), utils.PathHealthSignal{
		ActiveSessions:    clampUint16(active),
		HealthySessions:   clampUint16(active),
		DegradedSessions:  0,
		RecentEvictions:   0,
		TotalTCPEvictions: w.tcpEvictions.Load(),
		HasWANInfo:        true,
		Throttled:         false,
	}, true)
	w.triggerReplenish()
}

func (w *clientPathWorker) run() {
	go w.runPoolMaintainer()
	w.runControlLoop()
	w.epochMu.Lock()
	cancel := w.epochCancel
	w.epochMu.Unlock()
	if cancel != nil {
		cancel()
	}
	w.closeAllSessions()
}

func (w *clientPathWorker) triggerReplenish() {
	select {
	case w.replenishCh <- struct{}{}:
	default:
	}
}

func (w *clientPathWorker) sleepContext(d time.Duration) bool {
	if d <= 0 {
		return w.parent.ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-w.parent.ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (w *clientPathWorker) runControlLoop() {
	retryBase := w.parent.config.RetryInterval
	maxBackoff := w.parent.config.MaxRetryInterval
	if maxBackoff < retryBase {
		maxBackoff = retryBase
	}
	backoff := retryBase

	for {
		if w.parent.ctx.Err() != nil {
			return
		}

		epoch, _ := w.currentEpoch()

		w.parent.logger.Infof("path %q: establishing %s control channel to %s (edge_ip=%s, iface=%s, priority=%d, epoch=%d)",
			w.path.Name, w.parent.config.Mode, w.path.RemoteAddr, w.path.EdgeIP, w.path.BindIface, w.path.Priority, epoch)

		conn, respHeaders, err := network.WebSocketDialerWithHeaders(
			w.parent.ctx,
			w.path.RemoteAddr,
			w.path.EdgeIP,
			w.path.BindIface,
			"/channel",
			w.headers(epoch, 0),
			w.parent.config.DialTimeOut,
			w.parent.config.KeepAlive,
			true,
			w.parent.config.Token,
			w.parent.config.Mode,
			1,
			0,
			0,
		)
		if err != nil {
			if w.parent.ctx.Err() != nil {
				return
			}
			w.dialErrors.Add(1)
			w.parent.logger.Errorf("path %q: control channel dialer: %v (retrying in %s)", w.path.Name, err, backoff)
			if !w.sleepContext(backoff) {
				return
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		backoff = retryBase
		w.resetSessionDialBackoff()

		// Synchronize authoritative server path state from HTTP 101 headers
		// BEFORE computing desiredPool or triggering replenish so a restarted
		// client connecting to an already-demoted path never bursts full dials,
		// and a server restart clears stale serverDemoted immediately.
		if respHeaders != nil {
			switch strings.ToLower(strings.TrimSpace(respHeaders.Get(utils.HeaderPathState))) {
			case "demoted":
				w.onServerPathStateSync(true)
			case "healthy":
				w.onServerPathStateSync(false)
			}
		}

		// Reset desiredPool cleanly on control reconnect so stale bursts don't replay.
		resetDesired := int32(w.effectiveBasePool())
		if curActive := w.activeSessions.Load(); curActive > resetDesired {
			resetDesired = curActive
		}
		w.desiredPool.Store(resetDesired)

		readTimeout := 90 * time.Second
		if w.parent.config.KeepAlive > 0 && 3*w.parent.config.KeepAlive > readTimeout {
			readTimeout = 3 * w.parent.config.KeepAlive
		}
		if respHeaders != nil {
			if ms := utils.ParsePositiveIntHeader(respHeaders, utils.HeaderHeartbeatTimeoutMs, 0); ms > 0 {
				readTimeout = time.Duration(ms) * time.Millisecond
			}
		}

		w.controlUp.Store(true)
		w.parent.updateTunnelStatus()
		w.parent.logger.Infof("path %q: control channel established (heartbeat timeout %s, epoch=%d)", w.path.Name, readTimeout, epoch)

		w.triggerReplenish()
		timedOut := w.serveControlConn(conn, readTimeout)

		w.controlUp.Store(false)
		if timedOut {
			// Heartbeat timeout indicates the underlying path blackholed.
			// Advance epoch (aborting hung in-flight dials and ensuring the
			// server evicts old-epoch zombie sessions on reconnect) and force-close
			// existing sessions immediately without blocking on TLS closeNotify.
			w.advanceEpoch()
			w.closeAllSessions()
			w.desiredPool.Store(int32(w.path.ConnectionPool))
		}
		w.parent.updateTunnelStatus()

		if !w.sleepContext(retryBase) {
			return
		}
	}
}

func (w *clientPathWorker) serveControlConn(conn *websocket.Conn, readTimeout time.Duration) bool {
	ctrlCtx, ctrlCancel := context.WithCancel(w.parent.ctx)
	defer ctrlCancel()

	writeCh := make(chan []byte, 64)
	w.resetHealthReportState()
	w.resetInFlightEvicts()
	w.setControlSession(writeCh, ctrlCancel)
	defer w.setControlSession(nil, nil)
	w.flushPendingEvicts()

	readerDone := make(chan struct{})
	var timedOut atomic.Bool
	var closing atomic.Bool

	go func() {
		defer close(readerDone)
		for {
			if readTimeout > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
			}
			_, msg, err := conn.ReadMessage()
			if err != nil {
				if !closing.Load() && w.parent.ctx.Err() == nil {
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						timedOut.Store(true)
					}
					w.heartbeatErrors.Add(1)
					w.parent.logger.Warnf("path %q: control channel read failed: %v", w.path.Name, err)
				}
				return
			}
			if len(msg) == 0 {
				continue
			}

			switch msg[0] {
			case utils.SG_HB:
				w.lastHeartbeatNs.Store(time.Now().UnixNano())
				echo := append([]byte(nil), msg...)
				select {
				case writeCh <- echo:
				case <-w.parent.ctx.Done():
					return
				default:
					w.parent.logger.Warnf("path %q: control write queue full, dropping heartbeat echo", w.path.Name)
				}

			case utils.SG_Chan:
				if !w.canDialSession() {
					continue
				}
				if w.evictThrottle.isThrottled() {
					// While throttled/demoted, allow dialing exactly 1 dedicated idle
					// probe socket whenever no idle session exists and no dial is in
					// flight, bounded by MaxPool (avoids recovery deadlock when >=2
					// pre-existing sessions carry long-lived streams).
					inFlight := int(w.activeSessions.Load() + w.dialingSessions.Load())
					if w.dialingSessions.Load() == 0 && !w.hasIdleSession() && inFlight < w.path.MaxPool {
						select {
						case w.scaleUpCh <- struct{}{}:
						default:
						}
					}
					continue
				}
				for {
					cur := w.desiredPool.Load()
					inFlight := w.activeSessions.Load() + w.dialingSessions.Load()
					maxTarget := inFlight + 2
					if int(maxTarget) > w.path.MaxPool {
						maxTarget = int32(w.path.MaxPool)
					}
					if cur >= maxTarget {
						break
					}
					if w.desiredPool.CompareAndSwap(cur, cur+1) {
						break
					}
				}
				select {
				case w.scaleUpCh <- struct{}{}:
				default:
				}

			case utils.SG_PathState:
				if pathState, ok := utils.DecodePathState(msg); ok {
					switch pathState {
					case utils.PathStateDemoted:
						w.onServerPathStateSync(true)
					case utils.PathStateHealthy:
						w.onServerPathStateSync(false)
					case utils.PathStatePromoted:
						w.parent.logger.Infof("path %q: server confirmed synthetic probe promotion; restoring full pool", w.path.Name)
						w.onProbeHealthy()
					}
				}

			case utils.SG_SessionEvictAck:
				if ackSeq, ok := utils.DecodeSessionEvictAck(msg); ok {
					w.ackSessionEvictBatch(ackSeq)
				}

			case utils.SG_Closed:
				w.parent.logger.Warnf("path %q: control channel closed by server", w.path.Name)
				return

			default:
				w.heartbeatErrors.Add(1)
				w.parent.logger.Errorf("path %q: unexpected control message: %v", w.path.Name, msg[0])
				return
			}
		}
	}()

	writeTimeout := 10 * time.Second
	if w.parent.config.DialTimeOut > 0 && w.parent.config.DialTimeOut < writeTimeout {
		writeTimeout = w.parent.config.DialTimeOut
	}

	for {
		select {
		case <-ctrlCtx.Done():
			closing.Store(true)
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_ = conn.WriteMessage(websocket.BinaryMessage, []byte{utils.SG_Closed})
			utils.ForceClose(conn.NetConn(), conn)
			<-readerDone
			return false

		case <-readerDone:
			closing.Store(true)
			utils.ForceClose(conn.NetConn(), conn)
			return timedOut.Load()

		case payload := <-writeCh:
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err := conn.WriteMessage(websocket.BinaryMessage, payload); err != nil {
				if w.parent.ctx.Err() == nil {
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						timedOut.Store(true)
					}
					w.heartbeatErrors.Add(1)
					w.parent.logger.Warnf("path %q: control channel write failed: %v", w.path.Name, err)
				}
				closing.Store(true)
				utils.ForceClose(conn.NetConn(), conn)
				<-readerDone
				return timedOut.Load()
			}
		}
	}
}

func (w *clientPathWorker) canDialSession() bool {
	now := w.parent.now()
	if !w.evictThrottle.canDial(now) {
		return false
	}
	w.dialBackoffMu.Lock()
	defer w.dialBackoffMu.Unlock()
	return now.After(w.dialNextTryAt) || now.Equal(w.dialNextTryAt)
}

func (w *clientPathWorker) recordSessionDialFailure(dialStartedAt time.Time) {
	w.dialBackoffMu.Lock()
	defer w.dialBackoffMu.Unlock()
	// Coalesce concurrent failure waves so N parallel failing dials only double backoff once.
	if !w.lastBackoffUpdate.IsZero() && dialStartedAt.Before(w.lastBackoffUpdate) {
		return
	}
	now := w.parent.now()
	w.lastBackoffUpdate = now
	if w.dialBackoff <= 0 {
		w.dialBackoff = w.parent.config.RetryInterval
	} else {
		w.dialBackoff *= 2
		if w.dialBackoff > w.parent.config.MaxRetryInterval {
			w.dialBackoff = w.parent.config.MaxRetryInterval
		}
	}
	w.dialNextTryAt = now.Add(w.dialBackoff)
}

func (w *clientPathWorker) resetSessionDialBackoff() {
	w.dialBackoffMu.Lock()
	defer w.dialBackoffMu.Unlock()
	w.dialBackoff = 0
	w.dialNextTryAt = time.Time{}
	w.lastBackoffUpdate = time.Time{}
}

func (w *clientPathWorker) runPoolMaintainer() {
	replenishTicker := time.NewTicker(w.parent.config.ReplenishInterval)
	defer replenishTicker.Stop()

	for {
		select {
		case <-w.parent.ctx.Done():
			return

		case <-w.replenishCh:
			if w.controlUp.Load() && w.canDialSession() {
				w.spawnUpTo(w.effectiveBasePool())
			}

		case <-replenishTicker.C:
			w.flushPendingEvicts()
			w.trimUnusedDesiredPool()
			if w.controlUp.Load() && w.canDialSession() {
				w.spawnUpTo(w.effectiveBasePool())
			}

		case <-w.scaleUpCh:
			if w.controlUp.Load() && w.canDialSession() {
				if w.evictThrottle.isThrottled() {
					if w.dialingSessions.Load() == 0 && !w.hasIdleSession() {
						probeTarget := int(w.activeSessions.Load()) + 1
						if probeTarget < 1 {
							probeTarget = 1
						}
						if probeTarget > w.path.MaxPool {
							probeTarget = w.path.MaxPool
						}
						w.spawnUpTo(probeTarget)
					}
					continue
				}
				target := int(w.desiredPool.Load())
				if target < w.path.ConnectionPool {
					target = w.path.ConnectionPool
				}
				if target > w.path.MaxPool {
					target = w.path.MaxPool
				}
				w.spawnUpTo(target)
			}
		}
	}
}

// trimUnusedDesiredPool keeps desiredPool aligned with actual active+dialing
// sessions (floored at ConnectionPool) after the server drains surplus idle sessions.
func (w *clientPathWorker) trimUnusedDesiredPool() {
	basePool := int32(w.effectiveBasePool())
	for {
		cur := w.desiredPool.Load()
		if cur <= basePool {
			return
		}
		floor := w.activeSessions.Load() + w.dialingSessions.Load()
		if floor < basePool {
			floor = basePool
		}
		if cur <= floor {
			return
		}
		if w.desiredPool.CompareAndSwap(cur, floor) {
			return
		}
	}
}

func (w *clientPathWorker) spawnUpTo(target int) {
	if target > w.path.MaxPool {
		target = w.path.MaxPool
	}
	epoch, epochCtx := w.currentEpoch()
	for w.controlUp.Load() && epochCtx.Err() == nil {
		inFlight := int(w.activeSessions.Load() + w.dialingSessions.Load())
		if inFlight >= target {
			return
		}
		w.dialingSessions.Add(1)
		go w.dialAndServeSession(epochCtx, epoch)
	}
}

func (w *clientPathWorker) closeAllSessions() {
	w.sessMu.Lock()
	list := make([]*clientSessionEntry, 0, len(w.sessions))
	for _, entry := range w.sessions {
		list = append(list, entry)
	}
	w.sessMu.Unlock()

	for _, entry := range list {
		entry.forceClose()
	}
}

func (w *clientPathWorker) dialAndServeSession(epochCtx context.Context, epoch uint64) {
	dialDone := false
	finishDial := func() {
		if !dialDone {
			dialDone = true
			w.dialingSessions.Add(-1)
		}
	}
	defer finishDial()

	dialStartedAt := w.parent.now()
	sessionID := w.parent.nextSessionID.Add(1)
	w.parent.logger.Debugf("path %q: initiating new %s tunnel session #%d to %s (epoch=%d)",
		w.path.Name, w.parent.config.Mode, sessionID, w.path.RemoteAddr, epoch)

	tunnelWSConn, _, err := network.WebSocketDialerWithHeaders(
		epochCtx,
		w.path.RemoteAddr,
		w.path.EdgeIP,
		w.path.BindIface,
		"/tunnel",
		w.headers(epoch, sessionID),
		w.parent.config.DialTimeOut,
		w.parent.config.KeepAlive,
		w.parent.config.Nodelay,
		w.parent.config.Token,
		w.parent.config.Mode,
		1,
		2*1024*1024,
		2*1024*1024,
	)
	if err != nil {
		if epochCtx.Err() == nil {
			w.dialErrors.Add(1)
			w.recordSessionDialFailure(dialStartedAt)
			w.parent.logger.Errorf("path %q: tunnel session dialer: %v", w.path.Name, err)
		}
		return
	}

	rawConn := tunnelWSConn.NetConn()

	// Send the single ready byte after HTTP 101 Upgrade finishes so the server
	// never writes initial smux frames into gorilla/websocket's bufio.Reader.
	writeTimeout := 10 * time.Second
	if w.parent.config.DialTimeOut > 0 && w.parent.config.DialTimeOut < writeTimeout {
		writeTimeout = w.parent.config.DialTimeOut
	}
	_ = rawConn.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err := rawConn.Write([]byte{utils.TunnelReadyByte}); err != nil {
		utils.ForceClose(rawConn, tunnelWSConn)
		if epochCtx.Err() == nil {
			w.dialErrors.Add(1)
			w.recordSessionDialFailure(dialStartedAt)
			w.parent.logger.Errorf("path %q: failed to send tunnel ready byte: %v", w.path.Name, err)
		}
		return
	}
	_ = rawConn.SetWriteDeadline(time.Time{})

	session, err := smux.Server(rawConn, w.parent.smuxConfig)
	if err != nil {
		utils.ForceClose(rawConn, tunnelWSConn)
		w.dialErrors.Add(1)
		w.recordSessionDialFailure(dialStartedAt)
		w.parent.logger.Errorf("path %q: failed to create mux session: %v", w.path.Name, err)
		return
	}

	w.resetSessionDialBackoff()

	entry := &clientSessionEntry{
		id:      sessionID,
		session: session,
		rawConn: rawConn,
		wsConn:  tunnelWSConn,
	}

	w.sessMu.Lock()
	if epochCtx.Err() != nil {
		w.sessMu.Unlock()
		entry.forceClose()
		return
	}
	w.sessions[session] = entry
	w.activeSessions.Add(1)
	w.sessMu.Unlock()
	finishDial()

	defer func() {
		w.sessMu.Lock()
		delete(w.sessions, session)
		w.sessMu.Unlock()
		w.activeSessions.Add(-1)
		// If this session ended outside probeSessionsHealth (e.g. WAN EOF/reset),
		// queue an eviction notice over /channel so a proxy-fronted server drops any zombie immediately.
		if entry.closed.CompareAndSwap(false, true) && epochCtx.Err() == nil {
			w.enqueueSessionEvicts(epoch, utils.EvictReasonClosed, []uint64{entry.id})
		}
		entry.forceClose()
		w.trimUnusedDesiredPool()
		if w.controlUp.Load() && epochCtx.Err() == nil {
			w.triggerReplenish()
		}
	}()

	for {
		stream, err := session.AcceptStream()
		if err != nil {
			if w.parent.ctx.Err() == nil {
				w.parent.logger.Debugf("path %q: session closed: %v", w.path.Name, err)
			}
			return
		}

		remoteAddr, err := utils.ReceiveBinaryString(stream)
		if err != nil {
			w.parent.logger.Errorf("path %q: unable to get target address from stream: %v", w.path.Name, err)
			_ = stream.Close()
			continue
		}

		if remoteAddr == utils.ProbeStreamTarget {
			go w.handleProbeStream(entry, stream)
			continue
		}

		entry.activeStreams.Add(1)
		w.activeStreams.Add(1)
		w.totalStreams.Add(1)
		go func(e *clientSessionEntry, st *smux.Stream, target string) {
			defer e.activeStreams.Add(-1)
			defer w.activeStreams.Add(-1)
			w.parent.localDialer(st, target, func() {
				w.progressedStreams.Add(1)
			})
		}(entry, stream, remoteAddr)
	}
}

func (w *clientPathWorker) handleProbeStream(entry *clientSessionEntry, stream *smux.Stream) {
	const maxHealthyProbeRetrans = 4

	knownWAN := w.wanTCPInfoCapable.Load()
	if !knownWAN {
		if cached := entry.lastTCPInfo.Load(); cached != nil && cached.Supported && !cached.Loopback {
			knownWAN = true
			w.wanTCPInfoCapable.Store(true)
		}
	}

	var preInfo network.TCPHealthInfo
	if w.parent.tcpProbe != nil {
		preInfo = w.parent.tcpProbe(entry.rawConn)
		if preInfo.Supported && !preInfo.Loopback {
			knownWAN = true
			w.wanTCPInfoCapable.Store(true)
		}
	}

	err := utils.HandleProbeStream(stream, func() byte {
		if w.parent.tcpProbe == nil {
			if knownWAN {
				return utils.ProbeStatusUnavailable
			}
			return byte(network.TCPHealthHealthy)
		}
		postInfo := w.parent.tcpProbe(entry.rawConn)
		if postInfo.Supported && !postInfo.Loopback {
			knownWAN = true
			w.wanTCPInfoCapable.Store(true)
		}
		// On WAN-capable platforms, require BOTH pre-transfer and post-transfer
		// TCP_INFO samples so neither missing post-ACK state nor skipped
		// TotalRetrans delta verification can masquerade as healthy.
		if knownWAN && (!preInfo.Supported || !postInfo.Supported) {
			return utils.ProbeStatusUnavailable
		}
		if !postInfo.Supported {
			return byte(network.TCPHealthHealthy)
		}
		infoCopy := postInfo
		entry.lastTCPInfo.Store(&infoCopy)
		tcpLevel := network.ClassifyTCPHealth(postInfo)
		// After ProbeAckByte arrives Unacked is usually 0, so also reject
		// links that incurred heavy retransmissions during the 64 KB probe.
		if tcpLevel == network.TCPHealthHealthy && !postInfo.Loopback && preInfo.Supported &&
			postInfo.TotalRetrans >= preInfo.TotalRetrans &&
			postInfo.TotalRetrans-preInfo.TotalRetrans >= maxHealthyProbeRetrans {
			tcpLevel = network.TCPHealthDegraded
		}
		if tcpLevel != network.TCPHealthHealthy {
			entry.tcpDegraded.Store(true)
		} else {
			entry.tcpDegraded.Store(false)
			entry.tcpDegradedTicks.Store(0)
		}
		return byte(tcpLevel)
	}, w.parent.config.ProbeStreamTimeout)
	if err != nil {
		w.parent.logger.Debugf("path %q: synthetic probe stream on session #%d failed: %v", w.path.Name, entry.id, err)
	}
	// Do not prematurely clear eviction throttling here: wait for the server's
	// authoritative SG_PathState(promoted) confirmation once completeProbe promotes.
}

type streamProgressConn struct {
	net.Conn
	once       sync.Once
	onProgress func()
}

func (c *streamProgressConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 && c.onProgress != nil {
		c.once.Do(c.onProgress)
	}
	return n, err
}

func (c *WsMuxTransport) localDialer(stream *smux.Stream, remoteAddr string, onProgress func()) {
	port, resolvedAddr, err := network.ResolveRemoteAddr(remoteAddr)
	if err != nil {
		c.logger.Infof("failed to resolve remote port: %v", err)
		_ = stream.Close()
		return
	}

	var sendBuf, recvBuf int
	if strings.Contains(resolvedAddr, "127.0.0.1") {
		sendBuf = 32 * 1024
		recvBuf = 32 * 1024
	}

	localConnection, err := network.TcpDialer(c.ctx, resolvedAddr, "", c.config.DialTimeOut, c.config.KeepAlive, true, 1, recvBuf, sendBuf, 0)
	if err != nil {
		c.logger.Errorf("local dialer: %v", err)
		_ = stream.Close()
		return
	}

	c.logger.Debugf("connected to local address %s successfully", remoteAddr)

	var tunnelConn net.Conn = stream
	if onProgress != nil {
		tunnelConn = &streamProgressConn{Conn: stream, onProgress: onProgress}
	}
	handlers.TCPConnectionHandler(c.ctx, false, tunnelConn, localConnection, c.logger, c.usageMonitor, int(port), c.config.Sniffer)
}
