package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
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
	localChannel chan LocalTCPConn
	dispatchSem  chan struct{}
	scheduler    *pathScheduler
	usageMonitor *web.Usage

	readyOnce  sync.Once
	readyCh    chan struct{}
	addrMu     sync.RWMutex
	tunnelAddr string
	localAddrs []string
}

type WsMuxConfig struct {
	BindAddr               string
	Token                  string
	SnifferLog             string
	TLSCertFile            string // Default TLS certificate file
	TLSKeyFile             string // Default TLS key file
	TLSCerts               []config.TLSCertConfig
	TunnelStatus           string
	Ports                  []string
	Nodelay                bool
	Sniffer                bool
	KeepAlive              time.Duration
	Heartbeat              time.Duration
	HeartbeatTimeout       time.Duration
	Spillover              bool
	ScaleCooldown          time.Duration
	DecayInterval          time.Duration
	StallThreshold         time.Duration
	StallCooldown          time.Duration
	MaxStallsBeforeEvict   int
	HealthProbeInterval    time.Duration
	PathEvictionWindow     time.Duration
	CircuitBaseBackoff     time.Duration
	CircuitMaxBackoff      time.Duration
	CircuitStabilityWindow time.Duration
	ProbeInterval          time.Duration
	ProbeTimeout           time.Duration
	ProbePayloadBytes      int
	TCPProbe               func(net.Conn) network.TCPHealthInfo
	ChannelSize            int
	MuxCon                 int
	MuxVersion             int
	MaxFrameSize           int
	MaxReceiveBuffer       int
	MaxStreamBuffer        int
	WebPort                int
	WebAddr                string
	Mode                   config.TransportType // wsmux or wssmux
	ProxyProtocol          bool
}

func NewWSMuxServer(parentCtx context.Context, cfg *WsMuxConfig, logger *logrus.Logger) *WsMuxTransport {
	ctx, cancel := context.WithCancel(parentCtx)

	if cfg.ChannelSize <= 0 {
		cfg.ChannelSize = 2048
	}
	if cfg.MuxCon <= 0 {
		cfg.MuxCon = 8
	}
	if cfg.MuxVersion <= 0 || cfg.MuxVersion > 2 {
		cfg.MuxVersion = 2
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
	if cfg.Heartbeat <= 0 {
		cfg.Heartbeat = 40 * time.Second
	}
	if cfg.HeartbeatTimeout <= 0 {
		cfg.HeartbeatTimeout = cfg.Heartbeat*2 + 5*time.Second
	} else if cfg.HeartbeatTimeout <= cfg.Heartbeat {
		adjusted := cfg.Heartbeat*2 + time.Second
		if logger != nil {
			logger.Warnf("heartbeat_timeout (%s) must exceed heartbeat (%s); adjusting to %s", cfg.HeartbeatTimeout, cfg.Heartbeat, adjusted)
		}
		cfg.HeartbeatTimeout = adjusted
	}
	if cfg.DecayInterval <= 0 {
		cfg.DecayInterval = 15 * time.Second
	}
	if cfg.StallThreshold <= 0 {
		cfg.StallThreshold = 1500 * time.Millisecond
	}
	if cfg.StallCooldown <= 0 {
		cfg.StallCooldown = 5 * time.Second
	}
	if cfg.MaxStallsBeforeEvict <= 0 {
		cfg.MaxStallsBeforeEvict = 2
	}
	if cfg.HealthProbeInterval <= 0 {
		cfg.HealthProbeInterval = 2 * time.Second
	}
	if cfg.ProbeInterval <= 0 {
		cfg.ProbeInterval = 2 * time.Second
	}
	if cfg.ProbeTimeout <= 0 {
		cfg.ProbeTimeout = 5 * time.Second
	}
	if cfg.ProbePayloadBytes <= 0 {
		cfg.ProbePayloadBytes = 64 * 1024
	}

	listenAddr := strings.TrimSpace(cfg.WebAddr)
	if listenAddr == "" && cfg.WebPort > 0 {
		listenAddr = fmt.Sprintf(":%d", cfg.WebPort)
	}

	server := &WsMuxTransport{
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
		localChannel: make(chan LocalTCPConn, cfg.ChannelSize),
		dispatchSem:  make(chan struct{}, 64),
		usageMonitor: web.NewDataStore(listenAddr, ctx, cfg.SnifferLog, cfg.Sniffer, &cfg.TunnelStatus, logger),
		readyCh:      make(chan struct{}),
	}

	server.scheduler = newPathSchedulerWithOptions(schedulerOptions{
		scaleCooldown:          cfg.ScaleCooldown,
		stallCooldown:          cfg.StallCooldown,
		maxStallsBeforeEvict:   cfg.MaxStallsBeforeEvict,
		pathEvictionWindow:     cfg.PathEvictionWindow,
		circuitBaseBackoff:     cfg.CircuitBaseBackoff,
		circuitMaxBackoff:      cfg.CircuitMaxBackoff,
		circuitStabilityWindow: cfg.CircuitStabilityWindow,
		tcpProbe:               cfg.TCPProbe,
		onChange:               server.updateTunnelStatus,
	})
	server.usageMonitor.SetPathStatusProvider(server.PathStatus)
	return server
}

// UsageMonitor returns the HTTP monitoring store (used by /api/paths and /metrics).
func (s *WsMuxTransport) UsageMonitor() *web.Usage {
	return s.usageMonitor
}

// PathStatus returns a live status snapshot of all paths registered with this server.
func (s *WsMuxTransport) PathStatus() web.PathStatusReport {
	return s.scheduler.snapshot()
}

// Ready is closed once the tunnel listener is bound and accepting connections.
func (s *WsMuxTransport) Ready() <-chan struct{} {
	return s.readyCh
}

// TunnelAddr returns the actual bound address of the tunnel WebSocket listener.
func (s *WsMuxTransport) TunnelAddr() string {
	s.addrMu.RLock()
	defer s.addrMu.RUnlock()
	return s.tunnelAddr
}

// LocalAddrs returns the actual bound addresses of all forwarded port listeners.
func (s *WsMuxTransport) LocalAddrs() []string {
	s.addrMu.RLock()
	defer s.addrMu.RUnlock()
	out := make([]string, len(s.localAddrs))
	copy(out, s.localAddrs)
	return out
}

func (s *WsMuxTransport) Start() {
	if err := s.StartWithError(); err != nil {
		s.logger.Fatalf("%v", err)
	}
}

// StartWithError initializes TLS (for wssmux), starts the HTTP/WS tunnel listener,
// binds all configured forwarded port listeners immediately, and launches dispatch workers.
func (s *WsMuxTransport) StartWithError() error {
	var tlsCfg *tls.Config
	if s.config.Mode == config.WSSMUX {
		var err error
		tlsCfg, err = buildServerTLSConfig(s.config.TLSCertFile, s.config.TLSKeyFile, s.config.TLSCerts)
		if err != nil {
			return err
		}
	}

	ln, err := net.Listen("tcp", s.config.BindAddr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", s.config.BindAddr, err)
	}

	s.addrMu.Lock()
	s.tunnelAddr = ln.Addr().String()
	s.addrMu.Unlock()

	listenAddr := strings.TrimSpace(s.config.WebAddr)
	if listenAddr == "" && s.config.WebPort > 0 {
		listenAddr = fmt.Sprintf(":%d", s.config.WebPort)
	}
	if listenAddr != "" {
		go s.usageMonitor.Monitor()
	}

	s.updateTunnelStatus()

	// Start forwarded port listeners and dispatch loops immediately so individual
	// path disconnects never bounce listening ports or kill healthy paths.
	if err := s.startPortMappings(); err != nil {
		s.cancel()
		_ = ln.Close()
		return err
	}

	numWorkers := runtime.NumCPU()
	if numWorkers > 4 {
		numWorkers = 4
	}
	if numWorkers < 1 {
		numWorkers = 1
	}
	s.logger.Infof("starting %d dispatch workers for %s server", numWorkers, s.config.Mode)
	for i := 0; i < numWorkers; i++ {
		go s.handleLoop()
	}

	go s.runDecayLoop()
	go s.runHealthProbeLoop()
	go s.runSyntheticProbeLoop()
	go s.serveTunnelListener(ln, tlsCfg)
	s.readyOnce.Do(func() { close(s.readyCh) })
	return nil
}

func (s *WsMuxTransport) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
}

func (s *WsMuxTransport) runDecayLoop() {
	ticker := time.NewTicker(s.config.DecayInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			if drained := s.scheduler.decaySurplusSessions(s.config.DecayInterval); drained > 0 {
				s.logger.Debugf("drained %d idle surplus session(s)", drained)
			}
		}
	}
}

func (s *WsMuxTransport) runHealthProbeLoop() {
	ticker := time.NewTicker(s.config.HealthProbeInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			evicted, scaleTargets := s.scheduler.probeSessionsHealth()
			triggerScaleChannels(scaleTargets)
			for _, ev := range evicted {
				s.logger.Warnf("path %q: evicting degraded TCP session #%d (rto=%s, rtt=%s, cwnd=%d, unacked=%d, retrans=%d, total_retrans=%d, lost=%d, backoff=%d, retransmits=%d)",
					ev.pathName, ev.sessionID, ev.info.RTO, ev.info.RTT, ev.info.SndCwnd, ev.info.Unacked, ev.info.Retrans, ev.info.TotalRetrans, ev.info.Lost, ev.info.Backoff, ev.info.Retransmits)
			}
		}
	}
}

func (s *WsMuxTransport) runSyntheticProbeLoop() {
	ticker := time.NewTicker(s.config.ProbeInterval)
	defer ticker.Stop()

	runDue := func() {
		tasks, scaleTargets := s.scheduler.takeDueProbes(time.Time{})
		triggerScaleChannels(scaleTargets)
		for _, task := range tasks {
			go s.executeSyntheticProbe(task)
		}
	}

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.scheduler.probeReadyNotify():
			runDue()
		case <-ticker.C:
			runDue()
		}
	}
}

func (s *WsMuxTransport) executeSyntheticProbe(task probeTask) {
	if s.ctx.Err() != nil {
		s.scheduler.completeProbe(task, false, network.TCPHealthSevere, time.Time{})
		return
	}

	// Single end-to-end deadline covering smux OpenStream, target write,
	// bidirectional transfer, AND stream.Close (smux v1.5.27 uses a 30s
	// internal writeTimeout for OpenStream/FIN that ignores stream deadlines).
	// Because task.session is reserved exclusively as an idle probe socket,
	// force-closing it on timeout unblocks immediately without touching any
	// user streams.
	probeCtx, probeCancel := context.WithTimeout(s.ctx, s.config.ProbeTimeout)
	defer probeCancel()

	var timedOut atomic.Bool
	stopWatch := context.AfterFunc(probeCtx, func() {
		timedOut.Store(true)
		task.session.forceClose()
	})
	defer stopWatch()

	stream, err := task.session.session.OpenStream()
	if err != nil {
		_, nextBackoff := s.scheduler.completeProbe(task, false, network.TCPHealthSevere, time.Time{})
		if s.ctx.Err() == nil {
			s.logger.Warnf("path %q: synthetic probe OpenStream on session #%d failed: %v (next probe in %s)",
				task.pathName, task.session.id, err, nextBackoff)
		}
		return
	}

	rem := time.Until(func() time.Time { d, _ := probeCtx.Deadline(); return d }())
	if rem <= 0 {
		rem = time.Millisecond
	}
	_ = stream.SetWriteDeadline(time.Now().Add(rem))
	if err := utils.SendBinaryString(stream, utils.ProbeStreamTarget); err != nil {
		_ = stream.Close()
		_, nextBackoff := s.scheduler.completeProbe(task, false, network.TCPHealthSevere, time.Time{})
		if s.ctx.Err() == nil {
			s.logger.Warnf("path %q: synthetic probe target write on session #%d failed: %v (next probe in %s)",
				task.pathName, task.session.id, err, nextBackoff)
		}
		return
	}

	rem = time.Until(func() time.Time { d, _ := probeCtx.Deadline(); return d }())
	if rem <= 0 {
		rem = time.Millisecond
	}
	tcpLevelByte, err := utils.RunSyntheticProbe(stream, s.config.ProbePayloadBytes, rem)
	_ = stream.Close()
	if err != nil || timedOut.Load() {
		_, nextBackoff := s.scheduler.completeProbe(task, false, network.TCPHealthSevere, time.Time{})
		if s.ctx.Err() == nil {
			s.logger.Warnf("path %q: synthetic probe (%d bytes) on session #%d failed: %v (next probe in %s)",
				task.pathName, s.config.ProbePayloadBytes, task.session.id, err, nextBackoff)
		}
		return
	}

	// Stop the watchdog now that all network I/O finished cleanly. If stopWatch
	// returns false, the timeout callback already fired and force-closed the session.
	if !stopWatch() || timedOut.Load() {
		_, nextBackoff := s.scheduler.completeProbe(task, false, network.TCPHealthSevere, time.Time{})
		if s.ctx.Err() == nil {
			s.logger.Warnf("path %q: synthetic probe (%d bytes) on session #%d timed out at completion (next probe in %s)",
				task.pathName, s.config.ProbePayloadBytes, task.session.id, nextBackoff)
		}
		return
	}

	if tcpLevelByte == utils.ProbeStatusUnavailable {
		_, nextBackoff := s.scheduler.completeProbe(task, false, network.TCPHealthSevere, time.Time{})
		if s.ctx.Err() == nil {
			s.logger.Warnf("path %q: synthetic probe (%d bytes) on session #%d lacked post-transfer WAN TCP_INFO; staying demoted (next probe in %s)",
				task.pathName, s.config.ProbePayloadBytes, task.session.id, nextBackoff)
		}
		return
	}

	tcpLevel := network.TCPHealthLevel(tcpLevelByte)
	promoted, nextBackoff := s.scheduler.completeProbe(task, true, tcpLevel, time.Time{})
	if promoted {
		s.logger.Infof("path %q: synthetic probe (%d bytes) on session #%d passed with healthy TCP state; promoted back to healthy",
			task.pathName, s.config.ProbePayloadBytes, task.session.id)
	} else if s.ctx.Err() == nil {
		s.logger.Warnf("path %q: synthetic probe (%d bytes) on session #%d reported degraded client TCP health (level=%d); staying demoted (next probe in %s)",
			task.pathName, s.config.ProbePayloadBytes, task.session.id, tcpLevel, nextBackoff)
	}
}

func (s *WsMuxTransport) updateTunnelStatus() {
	report := s.scheduler.snapshot()
	upCount := 0
	for _, p := range report.Paths {
		if p.Up {
			upCount++
		}
	}
	if upCount > 0 {
		s.usageMonitor.SetTunnelStatus(fmt.Sprintf("Connected (%s, %d/%d paths, tier %d)",
			s.config.Mode, upCount, len(report.Paths), report.ActivePriorityTier))
	} else {
		s.usageMonitor.SetTunnelStatus(fmt.Sprintf("Disconnected (%s)", s.config.Mode))
	}
}

func (s *WsMuxTransport) serveTunnelListener(ln net.Listener, tlsCfg *tls.Config) {
	upgrader := websocket.Upgrader{
		ReadBufferSize:   16 * 1024,
		WriteBufferSize:  16 * 1024,
		HandshakeTimeout: 45 * time.Second,
		CheckOrigin: func(r *http.Request) bool {
			return true
		},
	}

	srv := &http.Server{
		Addr:              s.config.BindAddr,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       -1,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.logger.Tracef("received http request from %s (%s)", r.RemoteAddr, r.URL.Path)

			authHeader := r.Header.Get("Authorization")
			if authHeader != fmt.Sprintf("Bearer %v", s.config.Token) {
				s.logger.Warnf("unauthorized request from %s, closing connection", r.RemoteAddr)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			pathName := strings.TrimSpace(r.Header.Get(utils.HeaderPathName))
			if pathName == "" {
				pathName = "default"
			}
			clientID := strings.TrimSpace(r.Header.Get(utils.HeaderClientID))
			epoch := utils.ParseUint64Header(r.Header, utils.HeaderPathEpoch, 0)
			priority := utils.ParsePositiveIntHeader(r.Header, utils.HeaderPathPriority, 1)
			weight := utils.ParsePositiveIntHeader(r.Header, utils.HeaderPathWeight, 1)
			basePool := utils.ParsePositiveIntHeader(r.Header, utils.HeaderPathBasePool, 1)
			maxPool := utils.ParsePositiveIntHeader(r.Header, utils.HeaderPathMaxPool, 0)
			clientSessionID := utils.ParseUint64Header(r.Header, utils.HeaderSessionID, 0)

			switch {
			case r.URL.Path == "/channel":
				respHeader := http.Header{}
				respHeader.Set(utils.HeaderHeartbeatTimeoutMs, strconv.FormatInt(s.config.HeartbeatTimeout.Milliseconds(), 10))
				if s.scheduler.isPathDemoted(pathName) {
					respHeader.Set(utils.HeaderPathState, "demoted")
				} else {
					respHeader.Set(utils.HeaderPathState, "healthy")
				}
				conn, err := upgrader.Upgrade(w, r, respHeader)
				if err != nil {
					s.logger.Errorf("path %q: failed to upgrade control connection from %s: %v", pathName, r.RemoteAddr, err)
					return
				}
				s.handleControlConnection(pathName, clientID, epoch, priority, weight, basePool, maxPool, conn)

			case strings.HasPrefix(r.URL.Path, "/tunnel"):
				conn, err := upgrader.Upgrade(w, r, nil)
				if err != nil {
					s.logger.Errorf("path %q: failed to upgrade tunnel connection from %s: %v", pathName, r.RemoteAddr, err)
					return
				}
				rawConn := conn.NetConn()
				if err := s.waitTunnelReady(rawConn); err != nil {
					s.logger.Debugf("path %q: tunnel ready handshake failed from %s: %v", pathName, conn.RemoteAddr().String(), err)
					utils.ForceClose(rawConn, conn)
					return
				}
				session, err := smux.Client(rawConn, s.smuxConfig)
				if err != nil {
					s.logger.Errorf("path %q: failed to create mux session from %s: %v", pathName, conn.RemoteAddr().String(), err)
					utils.ForceClose(rawConn, conn)
					return
				}
				ts := s.scheduler.addSessionWithClientID(pathName, clientID, epoch, priority, weight, basePool, maxPool, clientSessionID, rawConn, session, s.config.MuxCon)
				if ts == nil {
					s.logger.Debugf("path %q: discarded stale/closed tunnel session from %s (client_id=%s epoch=%d)", pathName, conn.RemoteAddr().String(), clientID, epoch)
					return
				}
				s.logger.Debugf("path %q: accepted mux session #%d from %s (priority=%d weight=%d epoch=%d)", pathName, ts.id, conn.RemoteAddr().String(), priority, weight, epoch)

			default:
				http.NotFound(w, r)
			}
		}),
	}

	serveLn := ln
	if tlsCfg != nil {
		serveLn = tls.NewListener(ln, tlsCfg)
	}

	go func() {
		s.logger.Infof("%s server listening on %s", s.config.Mode, ln.Addr().String())
		if err := srv.Serve(serveLn); err != nil && err != http.ErrServerClosed {
			if s.ctx.Err() == nil {
				s.logger.Errorf("websocket server error on %s: %v", ln.Addr().String(), err)
			}
		}
	}()

	<-s.ctx.Done()

	s.logger.Infof("shutting down %s server on %s", s.config.Mode, ln.Addr().String())

	// Close listening socket first so BindAddr is released immediately for hot-reload,
	// then mark scheduler closed and force-close all active connections/sessions.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		_ = srv.Close()
	}
	s.scheduler.closeAll()
	s.drainLocalChannel()
}

// waitTunnelReady reads the single ready byte sent by the client immediately
// after HTTP 101 Upgrade finishes, preventing smux frames from coalescing with
// the 101 response inside gorilla/websocket's internal bufio.Reader.
func (s *WsMuxTransport) waitTunnelReady(rawConn net.Conn) error {
	stopCancel := context.AfterFunc(s.ctx, func() {
		_ = rawConn.SetDeadline(time.Now())
	})
	defer stopCancel()

	if err := rawConn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	var ready [1]byte
	if _, err := io.ReadFull(rawConn, ready[:]); err != nil {
		return err
	}
	if ready[0] != utils.TunnelReadyByte {
		return fmt.Errorf("unexpected tunnel ready byte: 0x%x", ready[0])
	}
	return rawConn.SetReadDeadline(time.Time{})
}

func (s *WsMuxTransport) drainLocalChannel() {
	for {
		select {
		case incoming := <-s.localChannel:
			if incoming.conn != nil {
				_ = incoming.conn.Close()
			}
		default:
			return
		}
	}
}

func (s *WsMuxTransport) handleControlConnection(pathName, clientID string, epoch uint64, priority, weight, basePool, maxPool int, conn *websocket.Conn) {
	pathCtx, pathCancel := context.WithCancel(s.ctx)
	accepted, state, reqCh, pathStateCh, oldConn, oldCancel, staleSessions := s.scheduler.registerControl(
		pathName, clientID, epoch, priority, weight, basePool, conn, pathCancel,
	)
	if !accepted {
		pathCancel()
		utils.ForceClose(conn.NetConn(), conn)
		return
	}
	if maxPool > 0 {
		s.scheduler.setPathMaxPool(pathName, maxPool)
	}

	if oldCancel != nil {
		oldCancel()
	}
	if oldConn != nil {
		go utils.ForceClose(oldConn.NetConn(), oldConn)
	}
	for _, stale := range staleSessions {
		go stale.forceClose()
	}

	s.updateTunnelStatus()
	s.logger.Infof("path %q: control channel established (priority=%d, weight=%d, epoch=%d, remote=%s)",
		pathName, priority, weight, epoch, conn.RemoteAddr().String())

	go s.runPathControlLoop(pathCtx, pathCancel, state, conn, reqCh, pathStateCh)
}

func (s *WsMuxTransport) runPathControlLoop(
	pathCtx context.Context,
	pathCancel context.CancelFunc,
	state *serverPathState,
	conn *websocket.Conn,
	reqCh chan struct{},
	pathStateCh chan byte,
) {
	var timedOut atomic.Bool
	defer func() {
		pathCancel()
		utils.ForceClose(conn.NetConn(), conn)
		evicted := s.scheduler.unregisterControl(state, conn, timedOut.Load())
		for _, ts := range evicted {
			go ts.forceClose()
		}
		s.updateTunnelStatus()
		s.logger.Infof("path %q: control channel disconnected (evicted_sessions=%d)", state.name, len(evicted))
	}()

	evictAckCh := make(chan uint32, 64)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		for {
			if s.config.HeartbeatTimeout > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(s.config.HeartbeatTimeout))
			}
			_, msg, err := conn.ReadMessage()
			if err != nil {
				if pathCtx.Err() == nil {
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						timedOut.Store(true)
					}
					state.heartbeatErrors.Add(1)
					s.logger.Warnf("path %q: control channel read failed: %v", state.name, err)
				}
				return
			}
			if len(msg) == 0 {
				continue
			}

			switch msg[0] {
			case utils.SG_HB:
				sentNs, ok := utils.DecodeHeartbeat(msg)
				if ok {
					s.scheduler.recordHeartbeat(state, sentNs)
				}
				s.logger.Tracef("path %q: heartbeat echo received", state.name)

			case utils.SG_PathHealth:
				if sig, ok := utils.DecodePathHealth(msg); ok {
					if s.scheduler.recordClientPathHealth(state.name, conn, sig, time.Time{}) {
						s.logger.Warnf("path %q: circuit opened from client WAN TCP health (healthy=%d degraded=%d recent_evict=%d throttled=%v)",
							state.name, sig.HealthySessions, sig.DegradedSessions, sig.RecentEvictions, sig.Throttled)
					}
				}

			case utils.SG_SessionEvict:
				if reason, seq, ids, ok := utils.DecodeSessionEvict(msg); ok {
					removed, tripped := s.scheduler.recordClientSessionEvict(state.name, conn, ids, reason, time.Time{})
					if tripped {
						s.logger.Warnf("path %q: circuit opened after client evicted %d session(s) (reason=%d, server_removed=%d)",
							state.name, len(ids), reason, removed)
					} else if removed > 0 {
						s.logger.Debugf("path %q: removed %d server session(s) matching client eviction notice (reason=%d)",
							state.name, removed, reason)
					}
					select {
					case evictAckCh <- seq:
					case <-pathCtx.Done():
						return
					default:
					}
				}

			case utils.SG_Closed:
				s.logger.Warnf("path %q: control channel closed by client", state.name)
				return

			default:
				state.heartbeatErrors.Add(1)
				s.logger.Errorf("path %q: unexpected message on control channel: %v", state.name, msg[0])
				return
			}
		}
	}()

	writeTimeout := 10 * time.Second
	if s.config.HeartbeatTimeout > 0 && s.config.HeartbeatTimeout < writeTimeout {
		writeTimeout = s.config.HeartbeatTimeout
	}

	sendFrame := func(payload []byte) error {
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		return conn.WriteMessage(websocket.BinaryMessage, payload)
	}

	markWriteErr := func(err error) {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			timedOut.Store(true)
		}
		state.heartbeatErrors.Add(1)
	}

	// Send an immediate heartbeat ping so initial RTT is measured right after connect.
	if err := sendFrame(utils.EncodeHeartbeat(time.Now().UnixNano())); err != nil {
		if pathCtx.Err() == nil {
			markWriteErr(err)
			s.logger.Warnf("path %q: failed to send initial heartbeat: %v", state.name, err)
		}
		pathCancel()
		utils.ForceClose(conn.NetConn(), conn)
		<-readerDone
		return
	}

	ticker := time.NewTicker(s.config.Heartbeat)
	defer ticker.Stop()

	for {
		select {
		case <-pathCtx.Done():
			_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
			_ = conn.WriteMessage(websocket.BinaryMessage, []byte{utils.SG_Closed})
			utils.ForceClose(conn.NetConn(), conn)
			<-readerDone
			return

		case <-readerDone:
			return

		case <-reqCh:
			if err := sendFrame([]byte{utils.SG_Chan}); err != nil {
				if pathCtx.Err() == nil {
					markWriteErr(err)
					s.logger.Warnf("path %q: failed to request new tunnel session: %v", state.name, err)
				}
				pathCancel()
				utils.ForceClose(conn.NetConn(), conn)
				<-readerDone
				return
			}

		case pathState := <-pathStateCh:
			if err := sendFrame(utils.EncodePathState(pathState)); err != nil {
				if pathCtx.Err() == nil {
					markWriteErr(err)
					s.logger.Warnf("path %q: failed to send path state update: %v", state.name, err)
				}
				pathCancel()
				utils.ForceClose(conn.NetConn(), conn)
				<-readerDone
				return
			}

		case ackSeq := <-evictAckCh:
			if err := sendFrame(utils.EncodeSessionEvictAck(ackSeq)); err != nil {
				if pathCtx.Err() == nil {
					markWriteErr(err)
					s.logger.Warnf("path %q: failed to send session eviction ack: %v", state.name, err)
				}
				pathCancel()
				utils.ForceClose(conn.NetConn(), conn)
				<-readerDone
				return
			}

		case <-ticker.C:
			if err := sendFrame(utils.EncodeHeartbeat(time.Now().UnixNano())); err != nil {
				if pathCtx.Err() == nil {
					markWriteErr(err)
					s.logger.Warnf("path %q: failed to send heartbeat: %v", state.name, err)
				}
				pathCancel()
				utils.ForceClose(conn.NetConn(), conn)
				<-readerDone
				return
			}
		}
	}
}

func (s *WsMuxTransport) startPortMappings() error {
	for _, portMapping := range s.config.Ports {
		parts := strings.Split(portMapping, "=")

		var localAddr, remoteAddr string

		if len(parts) == 1 {
			localPortOrRange := strings.TrimSpace(parts[0])
			remoteAddr = localPortOrRange

			if strings.Contains(localPortOrRange, "-") {
				rangeParts := strings.Split(localPortOrRange, "-")
				if len(rangeParts) != 2 {
					return fmt.Errorf("invalid port range format: %s", localPortOrRange)
				}
				startPort, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
				if err != nil || startPort < 1 || startPort > 65535 {
					return fmt.Errorf("invalid start port in range: %s", rangeParts[0])
				}
				endPort, err := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
				if err != nil || endPort < 1 || endPort > 65535 || endPort < startPort {
					return fmt.Errorf("invalid end port in range: %s", rangeParts[1])
				}
				for port := startPort; port <= endPort; port++ {
					if err := s.startLocalListener(fmt.Sprintf(":%d", port), strconv.Itoa(port)); err != nil {
						return err
					}
					time.Sleep(1 * time.Millisecond)
				}
				continue
			}

			port, err := strconv.Atoi(localPortOrRange)
			if err != nil || port < 1 || port > 65535 {
				return fmt.Errorf("invalid port format: %s", localPortOrRange)
			}
			localAddr = fmt.Sprintf(":%d", port)
		} else if len(parts) == 2 {
			localPortOrRange := strings.TrimSpace(parts[0])
			remoteAddr = strings.TrimSpace(parts[1])

			if strings.Contains(localPortOrRange, "-") {
				rangeParts := strings.Split(localPortOrRange, "-")
				if len(rangeParts) != 2 {
					return fmt.Errorf("invalid port range format: %s", localPortOrRange)
				}
				startPort, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
				if err != nil || startPort < 1 || startPort > 65535 {
					return fmt.Errorf("invalid start port in range: %s", rangeParts[0])
				}
				endPort, err := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
				if err != nil || endPort < 1 || endPort > 65535 || endPort < startPort {
					return fmt.Errorf("invalid end port in range: %s", rangeParts[1])
				}
				for port := startPort; port <= endPort; port++ {
					if err := s.startLocalListener(fmt.Sprintf(":%d", port), remoteAddr); err != nil {
						return err
					}
					time.Sleep(1 * time.Millisecond)
				}
				continue
			}

			port, err := strconv.Atoi(localPortOrRange)
			if err == nil && port > 1 && port < 65535 {
				localAddr = fmt.Sprintf(":%d", port)
			} else {
				localAddr = localPortOrRange
			}
		} else {
			return fmt.Errorf("invalid port mapping format: %s", portMapping)
		}

		if err := s.startLocalListener(localAddr, remoteAddr); err != nil {
			return err
		}
	}
	return nil
}

func (s *WsMuxTransport) startLocalListener(localAddr string, remoteAddr string) error {
	listener, err := net.Listen("tcp", localAddr)
	if err != nil {
		return fmt.Errorf("failed to start listener on %s: %w", localAddr, err)
	}

	s.addrMu.Lock()
	s.localAddrs = append(s.localAddrs, listener.Addr().String())
	s.addrMu.Unlock()

	s.logger.Infof("listener started successfully, listening on address: %s -> %s", listener.Addr().String(), remoteAddr)

	go func() {
		<-s.ctx.Done()
		_ = listener.Close()
	}()
	go s.acceptLocalConn(listener, remoteAddr)
	return nil
}

func (s *WsMuxTransport) acceptLocalConn(listener net.Listener, remoteAddr string) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			s.logger.Debugf("failed to accept connection on %s: %v", listener.Addr().String(), err)
			continue
		}

		tcpConn, ok := conn.(*net.TCPConn)
		if !ok {
			s.logger.Warnf("discarded non-TCP connection from %s", conn.RemoteAddr().String())
			_ = conn.Close()
			continue
		}

		if !s.config.Nodelay {
			if err := tcpConn.SetNoDelay(s.config.Nodelay); err != nil {
				s.logger.Warnf("failed to set TCP_NODELAY for %s: %v", tcpConn.RemoteAddr().String(), err)
			}
		}
		if err := tcpConn.SetKeepAlive(true); err != nil {
			s.logger.Warnf("failed to enable TCP keep-alive for %s: %v", tcpConn.RemoteAddr().String(), err)
		}
		if s.config.KeepAlive > 0 {
			if err := tcpConn.SetKeepAlivePeriod(s.config.KeepAlive); err != nil {
				s.logger.Warnf("failed to set TCP keep-alive period for %s: %v", tcpConn.RemoteAddr().String(), err)
			}
		}

		select {
		case <-s.ctx.Done():
			_ = conn.Close()
			return
		case s.localChannel <- LocalTCPConn{conn: conn, remoteAddr: remoteAddr, timeCreated: time.Now().UnixMilli()}:
			s.logger.Debugf("accepted incoming TCP connection from %s", tcpConn.RemoteAddr().String())
		default:
			s.logger.Warnf("local listener channel is full, discarding TCP connection from %s", tcpConn.RemoteAddr().String())
			_ = conn.Close()
		}
	}
}

func triggerScaleChannels(targets []chan struct{}) {
	for _, ch := range targets {
		if ch == nil {
			continue
		}
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (s *WsMuxTransport) handleLoop() {
	for {
		select {
		case <-s.ctx.Done():
			s.drainLocalChannel()
			return
		case incomingConn := <-s.localChannel:
			select {
			case <-s.ctx.Done():
				_ = incomingConn.conn.Close()
				s.drainLocalChannel()
				return
			case s.dispatchSem <- struct{}{}:
				go func(lc LocalTCPConn) {
					defer func() { <-s.dispatchSem }()
					s.dispatchConn(lc)
				}(incomingConn)
			}
		}
	}
}

func (s *WsMuxTransport) dispatchConn(incomingConn LocalTCPConn) {
	const (
		maxWait           = 3000 * time.Millisecond
		maxFailsPerPath   = 2
		sendTargetTimeout = 2 * time.Second
	)

	deadline := time.UnixMilli(incomingConn.timeCreated).Add(maxWait)
	pathFails := make(map[string]int)
	excludePaths := make(map[string]struct{})

	for {
		if s.ctx.Err() != nil {
			_ = incomingConn.conn.Close()
			return
		}
		if time.Now().After(deadline) {
			s.logger.Debugf("timed out waiting for tunnel session for %s", incomingConn.remoteAddr)
			_ = incomingConn.conn.Close()
			return
		}

		ts, scaleTargets, res := s.scheduler.acquireSession(s.config.Spillover, excludePaths)
		triggerScaleChannels(scaleTargets)

		if res != acquireOK {
			wait := 25 * time.Millisecond
			if rem := time.Until(deadline); rem < wait {
				wait = rem
			}
			if wait <= 0 {
				_ = incomingConn.conn.Close()
				return
			}
			timer := time.NewTimer(wait)
			select {
			case <-s.ctx.Done():
				timer.Stop()
				_ = incomingConn.conn.Close()
				return
			case <-s.scheduler.capacityNotify():
				timer.Stop()
			case <-timer.C:
			}
			continue
		}

		stream, err := ts.session.OpenStream()
		if err != nil {
			ts.releaseStream()
			s.logger.Debugf("path %q: failed to open stream on session #%d: %v", ts.pathName, ts.id, err)
			s.scheduler.markSessionFailed(ts)
			pathFails[ts.pathName]++
			if pathFails[ts.pathName] >= maxFailsPerPath {
				excludePaths[ts.pathName] = struct{}{}
			}
			continue
		}

		_ = stream.SetWriteDeadline(time.Now().Add(sendTargetTimeout))
		sendErr := utils.SendBinaryString(stream, incomingConn.remoteAddr)
		_ = stream.SetWriteDeadline(time.Time{})
		if sendErr != nil {
			_ = stream.Close()
			ts.releaseStream()
			s.logger.Debugf("path %q: failed to send target address on session #%d: %v", ts.pathName, ts.id, sendErr)
			s.scheduler.markSessionFailed(ts)
			pathFails[ts.pathName]++
			if pathFails[ts.pathName] >= maxFailsPerPath {
				excludePaths[ts.pathName] = struct{}{}
			}
			continue
		}

		s.scheduler.recordStreamOpened(ts.pathName)

		localPort := 0
		if tcpAddr, ok := incomingConn.conn.LocalAddr().(*net.TCPAddr); ok {
			localPort = tcpAddr.Port
		}

		go func(sess *trackedSession, st *smux.Stream, lc net.Conn, port int) {
			obs := newStreamHealthObserver(sess, s.config.StallThreshold)
			defer func() {
				stalled, waited, firstLocalNs := obs.evaluate(s.ctx.Err())
				if stalled {
					res := s.scheduler.recordSessionStall(sess, time.Now(), firstLocalNs)
					triggerScaleChannels(res.scaleTargets)
					if res.evicted {
						s.logger.Warnf("path %q: evicting stalled session #%d after %d consecutive 0-byte stall(s) (waited=%s, tcp_rto=%s, tcp_cwnd=%d)",
							sess.pathName, sess.id, res.strikes, waited.Round(time.Millisecond), res.tcpInfo.RTO, res.tcpInfo.SndCwnd)
					} else if res.strikes > 0 {
						s.logger.Debugf("path %q: session #%d recorded 0-byte stall (waited=%s, strikes=%d, cooldown=%s)",
							sess.pathName, sess.id, waited.Round(time.Millisecond), res.strikes, res.cooldown)
					}
				}
				obs.clearSuspect()
				sess.releaseStream()
				s.scheduler.notifyCapacity()
			}()
			handlers.TCPConnectionHandler(s.ctx, s.config.ProxyProtocol, obs.wrapLocal(lc), obs.wrapRemote(st), s.logger, s.usageMonitor, port, s.config.Sniffer)
		}(ts, stream, incomingConn.conn, localPort)
		return
	}
}
