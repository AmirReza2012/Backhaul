package transport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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
	config       *WsMuxConfig
	smuxConfig   *smux.Config
	parentctx    context.Context
	ctx          context.Context
	cancel       context.CancelFunc
	logger       *logrus.Logger
	usageMonitor *web.Usage
	clientID     string
	workers      []*clientPathWorker
}

type WsMuxConfig struct {
	RemoteAddr        string
	Token             string
	SnifferLog        string
	TunnelStatus      string
	Nodelay           bool
	Sniffer           bool
	KeepAlive         time.Duration
	RetryInterval     time.Duration
	MaxRetryInterval  time.Duration
	DialTimeOut       time.Duration
	ReplenishInterval time.Duration
	DecayInterval     time.Duration
	MuxVersion        int
	MaxFrameSize      int
	MaxReceiveBuffer  int
	MaxStreamBuffer   int
	ConnPoolSize      int
	WebPort           int
	WebAddr           string
	Mode              config.TransportType
	AggressivePool    bool
	EdgeIP            string
	BindIface         string
	Paths             []config.ClientPathConfig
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
	lastHeartbeatNs atomic.Int64

	replenishCh chan struct{}
	scaleUpCh   chan struct{}

	dialBackoffMu sync.Mutex
	dialNextTryAt time.Time
	dialBackoff   time.Duration

	sessMu   sync.Mutex
	sessions map[*smux.Session]struct{}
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
	if cfg.DecayInterval <= 0 {
		cfg.DecayInterval = 15 * time.Second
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
		config:       cfg,
		parentctx:    parentCtx,
		ctx:          ctx,
		cancel:       cancel,
		logger:       logger,
		usageMonitor: web.NewDataStore(listenAddr, ctx, cfg.SnifferLog, cfg.Sniffer, &cfg.TunnelStatus, logger),
		clientID:     generateClientID(),
	}

	paths := normalizeClientPaths(cfg)
	client.workers = make([]*clientPathWorker, 0, len(paths))
	for _, p := range paths {
		w := &clientPathWorker{
			parent:      client,
			path:        p,
			replenishCh: make(chan struct{}, 1),
			scaleUpCh:   make(chan struct{}, 32),
			sessions:    make(map[*smux.Session]struct{}),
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

	for _, w := range c.workers {
		go w.run()
	}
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
		sessions := int(w.activeSessions.Load())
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

		snapshots = append(snapshots, web.PathSnapshot{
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
		})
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

func (w *clientPathWorker) headers() http.Header {
	h := http.Header{}
	h.Set(utils.HeaderClientID, w.parent.clientID)
	h.Set(utils.HeaderPathName, w.path.Name)
	h.Set(utils.HeaderPathPriority, strconv.Itoa(w.path.Priority))
	h.Set(utils.HeaderPathWeight, strconv.Itoa(w.path.Weight))
	return h
}

func (w *clientPathWorker) run() {
	go w.runPoolMaintainer()
	w.runControlLoop()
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

		w.parent.logger.Infof("path %q: establishing %s control channel to %s (edge_ip=%s, iface=%s, priority=%d)",
			w.path.Name, w.parent.config.Mode, w.path.RemoteAddr, w.path.EdgeIP, w.path.BindIface, w.path.Priority)

		conn, respHeaders, err := network.WebSocketDialerWithHeaders(
			w.parent.ctx,
			w.path.RemoteAddr,
			w.path.EdgeIP,
			w.path.BindIface,
			"/channel",
			w.headers(),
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
		w.lastHeartbeatNs.Store(time.Now().UnixNano())
		w.parent.updateTunnelStatus()
		w.parent.logger.Infof("path %q: control channel established (heartbeat timeout %s)", w.path.Name, readTimeout)

		w.triggerReplenish()
		timedOut := w.serveControlConn(conn, readTimeout)

		w.controlUp.Store(false)
		if timedOut {
			// Heartbeat timeout indicates the underlying path blackholed; drop
			// half-open tunnel sessions on this path immediately so recovery
			// does not reuse zombie TCP sockets.
			w.closeAllSessions()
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

	go func() {
		defer close(readerDone)
		for {
			if readTimeout > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
			}
			_, msg, err := conn.ReadMessage()
			if err != nil {
				if w.parent.ctx.Err() == nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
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
				for {
					cur := w.desiredPool.Load()
					if int(cur) >= w.path.MaxPool {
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
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_ = conn.WriteMessage(websocket.BinaryMessage, []byte{utils.SG_Closed})
			_ = conn.Close()
			<-readerDone
			return false

		case <-readerDone:
			_ = conn.Close()
			return timedOut.Load()

		case payload := <-writeCh:
			_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err := conn.WriteMessage(websocket.BinaryMessage, payload); err != nil {
				if w.parent.ctx.Err() == nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						timedOut.Store(true)
					}
					w.heartbeatErrors.Add(1)
					w.parent.logger.Warnf("path %q: control channel write failed: %v", w.path.Name, err)
				}
				_ = conn.Close()
				<-readerDone
				return timedOut.Load()
			}
		}
	}
}

func (w *clientPathWorker) canDialSession() bool {
	w.dialBackoffMu.Lock()
	defer w.dialBackoffMu.Unlock()
	return time.Now().After(w.dialNextTryAt) || time.Now().Equal(w.dialNextTryAt)
}

func (w *clientPathWorker) recordSessionDialFailure() {
	w.dialBackoffMu.Lock()
	defer w.dialBackoffMu.Unlock()
	if w.dialBackoff <= 0 {
		w.dialBackoff = w.parent.config.RetryInterval
	} else {
		w.dialBackoff *= 2
		if w.dialBackoff > w.parent.config.MaxRetryInterval {
			w.dialBackoff = w.parent.config.MaxRetryInterval
		}
	}
	w.dialNextTryAt = time.Now().Add(w.dialBackoff)
}

func (w *clientPathWorker) resetSessionDialBackoff() {
	w.dialBackoffMu.Lock()
	defer w.dialBackoffMu.Unlock()
	w.dialBackoff = 0
	w.dialNextTryAt = time.Time{}
}

func (w *clientPathWorker) runPoolMaintainer() {
	replenishTicker := time.NewTicker(w.parent.config.ReplenishInterval)
	defer replenishTicker.Stop()

	decayTicker := time.NewTicker(w.parent.config.DecayInterval)
	defer decayTicker.Stop()

	for {
		select {
		case <-w.parent.ctx.Done():
			return

		case <-w.replenishCh:
			if w.controlUp.Load() && w.canDialSession() {
				w.spawnUpTo(w.path.ConnectionPool)
			}

		case <-replenishTicker.C:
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

		case <-decayTicker.C:
			w.maybeDecayPool()
		}
	}
}

func (w *clientPathWorker) spawnUpTo(target int) {
	if target > w.path.MaxPool {
		target = w.path.MaxPool
	}
	for w.controlUp.Load() && w.parent.ctx.Err() == nil {
		inFlight := int(w.activeSessions.Load() + w.dialingSessions.Load())
		if inFlight >= target {
			return
		}
		w.dialingSessions.Add(1)
		go w.dialAndServeSession()
	}
}

func (w *clientPathWorker) maybeDecayPool() {
	basePool := int32(w.path.ConnectionPool)
	curDesired := w.desiredPool.Load()
	active := w.activeSessions.Load()
	dialing := w.dialingSessions.Load()

	// Trim excess desiredPool if no extra sessions are active or currently dialing.
	if curDesired > basePool && active+dialing < curDesired {
		w.desiredPool.CompareAndSwap(curDesired, curDesired-1)
		curDesired = w.desiredPool.Load()
	}

	// If we have more active sessions than basePool, close one idle session and
	// lower desiredPool toward basePool. This also self-heals if an in-flight
	// dial completed after desiredPool already decayed.
	if active > basePool {
		if closed := w.closeOneIdleSession(); closed {
			if curDesired > basePool {
				w.desiredPool.CompareAndSwap(curDesired, curDesired-1)
			}
			w.parent.logger.Debugf("path %q: scaled down idle session (active=%d desired=%d)", w.path.Name, active-1, w.desiredPool.Load())
		}
	}
}

func (w *clientPathWorker) closeOneIdleSession() bool {
	w.sessMu.Lock()
	var victim *smux.Session
	for sess := range w.sessions {
		if sess.NumStreams() == 0 {
			victim = sess
			break
		}
	}
	w.sessMu.Unlock()

	if victim != nil {
		_ = victim.Close()
		return true
	}
	return false
}

func (w *clientPathWorker) closeAllSessions() {
	w.sessMu.Lock()
	list := make([]*smux.Session, 0, len(w.sessions))
	for sess := range w.sessions {
		list = append(list, sess)
	}
	w.sessMu.Unlock()

	for _, sess := range list {
		_ = sess.Close()
	}
}

func (w *clientPathWorker) dialAndServeSession() {
	dialDone := false
	finishDial := func() {
		if !dialDone {
			dialDone = true
			w.dialingSessions.Add(-1)
		}
	}
	defer finishDial()

	w.parent.logger.Debugf("path %q: initiating new %s tunnel session to %s",
		w.path.Name, w.parent.config.Mode, w.path.RemoteAddr)

	tunnelWSConn, _, err := network.WebSocketDialerWithHeaders(
		w.parent.ctx,
		w.path.RemoteAddr,
		w.path.EdgeIP,
		w.path.BindIface,
		"/tunnel",
		w.headers(),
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
		if w.parent.ctx.Err() == nil {
			w.dialErrors.Add(1)
			w.recordSessionDialFailure()
			w.parent.logger.Errorf("path %q: tunnel session dialer: %v", w.path.Name, err)
		}
		return
	}

	session, err := smux.Server(tunnelWSConn.NetConn(), w.parent.smuxConfig)
	if err != nil {
		_ = tunnelWSConn.Close()
		w.dialErrors.Add(1)
		w.recordSessionDialFailure()
		w.parent.logger.Errorf("path %q: failed to create mux session: %v", w.path.Name, err)
		return
	}

	w.resetSessionDialBackoff()

	w.sessMu.Lock()
	if w.parent.ctx.Err() != nil {
		w.sessMu.Unlock()
		_ = session.Close()
		_ = tunnelWSConn.Close()
		return
	}
	w.sessions[session] = struct{}{}
	w.activeSessions.Add(1)
	w.sessMu.Unlock()
	finishDial()

	defer func() {
		w.sessMu.Lock()
		delete(w.sessions, session)
		w.sessMu.Unlock()
		w.activeSessions.Add(-1)
		_ = session.Close()
		_ = tunnelWSConn.Close()
		if w.controlUp.Load() && w.parent.ctx.Err() == nil {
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

		w.activeStreams.Add(1)
		w.totalStreams.Add(1)
		go func(st *smux.Stream, target string) {
			defer w.activeStreams.Add(-1)
			w.parent.localDialer(st, target)
		}(stream, remoteAddr)
	}
}

func (c *WsMuxTransport) localDialer(stream *smux.Stream, remoteAddr string) {
	// Extract the port from the received address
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
