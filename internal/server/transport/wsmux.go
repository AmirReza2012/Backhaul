package transport

import (
	"context"
	"crypto/tls"
	"fmt"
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
	scheduler    *pathScheduler
	usageMonitor *web.Usage

	readyOnce  sync.Once
	readyCh    chan struct{}
	addrMu     sync.RWMutex
	tunnelAddr string
	localAddrs []string
}

type WsMuxConfig struct {
	BindAddr         string
	Token            string
	SnifferLog       string
	TLSCertFile      string // Default TLS certificate file
	TLSKeyFile       string // Default TLS key file
	TLSCerts         []config.TLSCertConfig
	TunnelStatus     string
	Ports            []string
	Nodelay          bool
	Sniffer          bool
	KeepAlive        time.Duration
	Heartbeat        time.Duration
	HeartbeatTimeout time.Duration
	Spillover        bool
	ScaleCooldown    time.Duration
	ChannelSize      int
	MuxCon           int
	MuxVersion       int
	MaxFrameSize     int
	MaxReceiveBuffer int
	MaxStreamBuffer  int
	WebPort          int
	WebAddr          string
	Mode             config.TransportType // wsmux or wssmux
	ProxyProtocol    bool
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
		scheduler:    newPathScheduler(cfg.ScaleCooldown),
		usageMonitor: web.NewDataStore(listenAddr, ctx, cfg.SnifferLog, cfg.Sniffer, &cfg.TunnelStatus, logger),
		readyCh:      make(chan struct{}),
	}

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

	go s.serveTunnelListener(ln, tlsCfg)
	s.readyOnce.Do(func() { close(s.readyCh) })
	return nil
}

func (s *WsMuxTransport) Stop() {
	if s.cancel != nil {
		s.cancel()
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
		Addr:        s.config.BindAddr,
		IdleTimeout: -1,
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
			priority := utils.ParsePositiveIntHeader(r.Header, utils.HeaderPathPriority, 1)
			weight := utils.ParsePositiveIntHeader(r.Header, utils.HeaderPathWeight, 1)

			switch {
			case r.URL.Path == "/channel":
				respHeader := http.Header{}
				respHeader.Set(utils.HeaderHeartbeatTimeoutMs, strconv.FormatInt(s.config.HeartbeatTimeout.Milliseconds(), 10))
				conn, err := upgrader.Upgrade(w, r, respHeader)
				if err != nil {
					s.logger.Errorf("path %q: failed to upgrade control connection from %s: %v", pathName, r.RemoteAddr, err)
					return
				}
				s.handleControlConnection(pathName, clientID, priority, weight, conn)

			case strings.HasPrefix(r.URL.Path, "/tunnel"):
				conn, err := upgrader.Upgrade(w, r, nil)
				if err != nil {
					s.logger.Errorf("path %q: failed to upgrade tunnel connection from %s: %v", pathName, r.RemoteAddr, err)
					return
				}
				session, err := smux.Client(conn.NetConn(), s.smuxConfig)
				if err != nil {
					s.logger.Errorf("path %q: failed to create mux session from %s: %v", pathName, conn.RemoteAddr().String(), err)
					_ = conn.Close()
					return
				}
				ts := s.scheduler.addSession(pathName, clientID, priority, weight, session, s.config.MuxCon)
				if ts == nil {
					s.logger.Debugf("path %q: discarded stale tunnel session from %s (old client_id=%s)", pathName, conn.RemoteAddr().String(), clientID)
					return
				}
				s.updateTunnelStatus()
				s.logger.Debugf("path %q: accepted mux session #%d from %s (priority=%d weight=%d)", pathName, ts.id, conn.RemoteAddr().String(), priority, weight)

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
	s.scheduler.closeAll()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		s.logger.Errorf("failed to gracefully shutdown websocket server: %v", err)
	}
}

func (s *WsMuxTransport) handleControlConnection(pathName, clientID string, priority, weight int, conn *websocket.Conn) {
	pathCtx, pathCancel := context.WithCancel(s.ctx)
	state, reqCh, oldConn, oldCancel, staleSessions := s.scheduler.registerControl(pathName, clientID, priority, weight, conn, pathCancel)

	if oldCancel != nil {
		oldCancel()
	}
	if oldConn != nil {
		_ = oldConn.Close()
	}
	for _, stale := range staleSessions {
		_ = stale.session.Close()
	}

	s.updateTunnelStatus()
	s.logger.Infof("path %q: control channel established (priority=%d, weight=%d, remote=%s)",
		pathName, priority, weight, conn.RemoteAddr().String())

	go s.runPathControlLoop(pathCtx, pathCancel, state, conn, reqCh)
}

func (s *WsMuxTransport) runPathControlLoop(
	pathCtx context.Context,
	pathCancel context.CancelFunc,
	state *serverPathState,
	conn *websocket.Conn,
	reqCh chan struct{},
) {
	var timedOut atomic.Bool
	defer func() {
		pathCancel()
		_ = conn.Close()
		evicted := s.scheduler.unregisterControl(state, conn, timedOut.Load())
		for _, ts := range evicted {
			_ = ts.session.Close()
		}
		s.updateTunnelStatus()
		s.logger.Infof("path %q: control channel disconnected (evicted_sessions=%d)", state.name, len(evicted))
	}()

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
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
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

	// Send an immediate heartbeat ping so initial RTT is measured right after connect.
	if err := sendFrame(utils.EncodeHeartbeat(time.Now().UnixNano())); err != nil {
		if pathCtx.Err() == nil {
			state.heartbeatErrors.Add(1)
			s.logger.Warnf("path %q: failed to send initial heartbeat: %v", state.name, err)
		}
		_ = conn.Close()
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
			_ = conn.Close()
			<-readerDone
			return

		case <-readerDone:
			return

		case <-reqCh:
			if err := sendFrame([]byte{utils.SG_Chan}); err != nil {
				if pathCtx.Err() == nil {
					state.heartbeatErrors.Add(1)
					s.logger.Warnf("path %q: failed to request new tunnel session: %v", state.name, err)
				}
				_ = conn.Close()
				<-readerDone
				return
			}

		case <-ticker.C:
			if err := sendFrame(utils.EncodeHeartbeat(time.Now().UnixNano())); err != nil {
				if pathCtx.Err() == nil {
					state.heartbeatErrors.Add(1)
					s.logger.Warnf("path %q: failed to send heartbeat: %v", state.name, err)
				}
				_ = conn.Close()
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
			return
		case incomingConn := <-s.localChannel:
			s.dispatchConn(incomingConn)
		}
	}
}

func (s *WsMuxTransport) dispatchConn(incomingConn LocalTCPConn) {
	const (
		maxWait         = 3000 * time.Millisecond
		maxOpenAttempts = 6
	)

	deadline := time.UnixMilli(incomingConn.timeCreated).Add(maxWait)
	openAttempts := 0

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

		ts, scaleTargets, res := s.scheduler.acquireSession(s.config.Spillover)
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

		openAttempts++
		stream, err := ts.session.OpenStream()
		if err != nil {
			ts.activeStreams.Add(-1)
			s.logger.Debugf("path %q: failed to open stream on session #%d: %v", ts.pathName, ts.id, err)
			if reqCh := s.scheduler.markSessionFailed(ts); reqCh != nil {
				triggerScaleChannels([]chan struct{}{reqCh})
			}
			s.updateTunnelStatus()
			if openAttempts >= maxOpenAttempts {
				_ = incomingConn.conn.Close()
				return
			}
			continue
		}

		if err := utils.SendBinaryString(stream, incomingConn.remoteAddr); err != nil {
			_ = stream.Close()
			ts.activeStreams.Add(-1)
			s.logger.Debugf("path %q: failed to send target address on session #%d: %v", ts.pathName, ts.id, err)
			if reqCh := s.scheduler.markSessionFailed(ts); reqCh != nil {
				triggerScaleChannels([]chan struct{}{reqCh})
			}
			s.updateTunnelStatus()
			if openAttempts >= maxOpenAttempts {
				_ = incomingConn.conn.Close()
				return
			}
			continue
		}

		s.scheduler.recordStreamOpened(ts.pathName)

		localPort := 0
		if tcpAddr, ok := incomingConn.conn.LocalAddr().(*net.TCPAddr); ok {
			localPort = tcpAddr.Port
		}

		go func(sess *trackedSession, st *smux.Stream, lc net.Conn, port int) {
			defer func() {
				sess.activeStreams.Add(-1)
				s.scheduler.notifyCapacity()
			}()
			handlers.TCPConnectionHandler(s.ctx, s.config.ProxyProtocol, lc, st, s.logger, s.usageMonitor, port, s.config.Sniffer)
		}(ts, stream, incomingConn.conn, localPort)
		return
	}
}
