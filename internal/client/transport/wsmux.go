package transport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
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

type clientPathWorker struct {
	parent *WsMuxTransport
	path   config.ClientPathConfig

	controlUp       atomic.Bool
	activeSessions  atomic.Int32
	dialingSessions atomic.Int32
	desiredPool     atomic.Int32
	activeStreams   atomic.Int32
	totalStreams    atomic.Uint64
	dialErrors      atomic.Uint64
	heartbeatErrors atomic.Uint64
	tcpEvictions    atomic.Uint64
	lastHeartbeatNs atomic.Int64

	replenishCh chan struct{}
	scaleUpCh   chan struct{}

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
		tcpProbe:              network.ProbeTCPHealth,
		tcpDegradedEvictTicks: 3,
	}

	paths := normalizeClientPaths(cfg)
	client.workers = make([]*clientPathWorker, 0, len(paths))
	for _, p := range paths {
		epochCtx, epochCancel := context.WithCancel(ctx)
		w := &clientPathWorker{
			parent:      client,
			path:        p,
			replenishCh: make(chan struct{}, 1),
			scaleUpCh:   make(chan struct{}, 32),
			epoch:       1,
			epochCtx:    epochCtx,
			epochCancel: epochCancel,
			sessions:    make(map[*smux.Session]*clientSessionEntry),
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

// probeSessionsHealth inspects live WAN tunnel sockets via TCP_INFO on Linux
// (no-op elsewhere), updating cached snapshots and conservatively evicting
// severely wedged sockets or persistently degraded outliers when healthy
// sibling sessions exist on the same path.
func (c *WsMuxTransport) probeSessionsHealth() []clientEvictedSession {
	if c.tcpProbe == nil {
		return nil
	}

	var (
		victims []*clientSessionEntry
		evicted []clientEvictedSession
	)

	for _, w := range c.workers {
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
			continue
		}

		type outcome struct {
			info  network.TCPHealthInfo
			level network.TCPHealthLevel
		}
		outcomes := make(map[*clientSessionEntry]outcome, len(live))
		for _, entry := range live {
			if entry.closed.Load() {
				continue
			}
			info := c.tcpProbe(entry.rawConn)
			if !info.Supported {
				continue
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
			if out, ok := outcomes[entry]; ok {
				if out.level == network.TCPHealthHealthy {
					healthyCount++
				}
			} else if !entry.tcpDegraded.Load() {
				healthyCount++
			}
		}

		var workerVictims []*clientSessionEntry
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
						evicted = append(evicted, clientEvictedSession{
							sessionID: entry.id,
							pathName:  w.path.Name,
							level:     out.level,
							info:      out.info,
						})
					}
				}

			case network.TCPHealthSevere:
				entry.tcpDegraded.Store(true)
				if entry.closed.CompareAndSwap(false, true) {
					w.tcpEvictions.Add(1)
					workerVictims = append(workerVictims, entry)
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
			victims = append(victims, workerVictims...)
		}
	}

	for _, v := range victims {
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
	now := time.Now()
	snapshots := make([]web.PathSnapshot, 0, len(c.workers))
	activeTier := 0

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

		state := "down"
		if up {
			state = "up"
			if activeTier == 0 || w.path.Priority < activeTier {
				activeTier = w.path.Priority
			}
		} else if controlUp || sessions > 0 {
			state = "degraded"
		}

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
			State:              state,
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

func (w *clientPathWorker) headers(epoch uint64) http.Header {
	h := http.Header{}
	h.Set(utils.HeaderClientID, w.parent.clientID)
	h.Set(utils.HeaderPathName, w.path.Name)
	h.Set(utils.HeaderPathPriority, strconv.Itoa(w.path.Priority))
	h.Set(utils.HeaderPathWeight, strconv.Itoa(w.path.Weight))
	h.Set(utils.HeaderPathBasePool, strconv.Itoa(w.path.ConnectionPool))
	h.Set(utils.HeaderPathEpoch, strconv.FormatUint(epoch, 10))
	return h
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
			w.headers(epoch),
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

		// Reset desiredPool cleanly on control reconnect so stale bursts don't replay.
		resetDesired := int32(w.path.ConnectionPool)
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
	writeCh := make(chan []byte, 64)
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
		case <-w.parent.ctx.Done():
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
	w.dialBackoffMu.Lock()
	defer w.dialBackoffMu.Unlock()
	now := time.Now()
	return now.After(w.dialNextTryAt) || now.Equal(w.dialNextTryAt)
}

func (w *clientPathWorker) recordSessionDialFailure(dialStartedAt time.Time) {
	w.dialBackoffMu.Lock()
	defer w.dialBackoffMu.Unlock()
	// Coalesce concurrent failure waves so N parallel failing dials only double backoff once.
	if !w.lastBackoffUpdate.IsZero() && dialStartedAt.Before(w.lastBackoffUpdate) {
		return
	}
	now := time.Now()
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
				w.spawnUpTo(w.path.ConnectionPool)
			}

		case <-replenishTicker.C:
			w.trimUnusedDesiredPool()
			if w.controlUp.Load() && w.canDialSession() {
				w.spawnUpTo(w.path.ConnectionPool)
			}

		case <-w.scaleUpCh:
			if w.controlUp.Load() && w.canDialSession() {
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
	basePool := int32(w.path.ConnectionPool)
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

	dialStartedAt := time.Now()
	w.parent.logger.Debugf("path %q: initiating new %s tunnel session to %s (epoch=%d)",
		w.path.Name, w.parent.config.Mode, w.path.RemoteAddr, epoch)

	tunnelWSConn, _, err := network.WebSocketDialerWithHeaders(
		epochCtx,
		w.path.RemoteAddr,
		w.path.EdgeIP,
		w.path.BindIface,
		"/tunnel",
		w.headers(epoch),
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
		id:      w.parent.nextSessionID.Add(1),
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

		entry.activeStreams.Add(1)
		w.activeStreams.Add(1)
		w.totalStreams.Add(1)
		go func(e *clientSessionEntry, st *smux.Stream, target string) {
			defer e.activeStreams.Add(-1)
			defer w.activeStreams.Add(-1)
			w.parent.localDialer(st, target)
		}(entry, stream, remoteAddr)
	}
}

func (c *WsMuxTransport) localDialer(stream *smux.Stream, remoteAddr string) {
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

	handlers.TCPConnectionHandler(c.ctx, false, stream, localConnection, c.logger, c.usageMonitor, int(port), c.config.Sniffer)
}
