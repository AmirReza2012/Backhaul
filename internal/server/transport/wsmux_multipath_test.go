package transport_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/musix/backhaul/config"
	clienttransport "github.com/musix/backhaul/internal/client/transport"
	servertransport "github.com/musix/backhaul/internal/server/transport"
	"github.com/musix/backhaul/internal/utils/network"
	"github.com/musix/backhaul/internal/web"
	"github.com/sirupsen/logrus"
)

func quietLogger() *logrus.Logger {
	l := logrus.New()
	l.SetOutput(io.Discard)
	l.SetLevel(logrus.ErrorLevel)
	return l
}

// generateSelfSignedCert creates a self-signed ECDSA certificate for cn/DNSNames in dir.
func generateSelfSignedCert(t *testing.T, dir, cn string) (certPath, keyPath string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	certPath = filepath.Join(dir, cn+".crt")
	keyPath = filepath.Join(dir, cn+".key")

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

// startEchoServer starts a local TCP echo server and returns its listen address.
func startEchoServer(t *testing.T, ctx context.Context) string {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// killableProxy simulates an upstream network path (e.g. a server IP or interface)
// that can be severed (dropping all live sockets and refusing new connections)
// and restored on demand.
type killableProxy struct {
	targetAddr string
	addr       string

	mu     sync.Mutex
	ln     net.Listener
	active map[net.Conn]struct{}
	up     atomic.Bool
}

func newKillableProxy(t *testing.T, targetAddr string) *killableProxy {
	t.Helper()
	p := &killableProxy{
		targetAddr: targetAddr,
		active:     make(map[net.Conn]struct{}),
	}
	p.Start(t)
	return p
}

func (p *killableProxy) Start(t *testing.T) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.up.Load() {
		return
	}
	bindAddr := p.addr
	if bindAddr == "" {
		bindAddr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		t.Fatalf("killableProxy listen on %s: %v", bindAddr, err)
	}
	p.ln = ln
	p.addr = ln.Addr().String()
	p.up.Store(true)
	go p.acceptLoop(ln)
}

func (p *killableProxy) Stop() {
	p.mu.Lock()
	p.up.Store(false)
	ln := p.ln
	p.ln = nil
	conns := make([]net.Conn, 0, len(p.active))
	for c := range p.active {
		conns = append(conns, c)
	}
	p.active = make(map[net.Conn]struct{})
	p.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (p *killableProxy) acceptLoop(ln net.Listener) {
	for {
		src, err := ln.Accept()
		if err != nil {
			return
		}
		dst, err := net.DialTimeout("tcp", p.targetAddr, 2*time.Second)
		if err != nil {
			_ = src.Close()
			continue
		}

		p.mu.Lock()
		if !p.up.Load() {
			p.mu.Unlock()
			_ = src.Close()
			_ = dst.Close()
			continue
		}
		p.active[src] = struct{}{}
		p.active[dst] = struct{}{}
		p.mu.Unlock()

		go func() {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(dst, src)
				_ = dst.Close()
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(src, dst)
				_ = src.Close()
			}()
			wg.Wait()
			p.mu.Lock()
			delete(p.active, src)
			delete(p.active, dst)
			p.mu.Unlock()
		}()
	}
}

func waitFor(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out after %s waiting for: %s", timeout, desc)
}

func findPath(report web.PathStatusReport, name string) (web.PathSnapshot, bool) {
	for _, p := range report.Paths {
		if p.Name == name {
			return p, true
		}
	}
	return web.PathSnapshot{}, false
}

func echoRoundTrip(t *testing.T, addr string, payload []byte) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q, want %q", got, payload)
	}
}

func TestWSSMuxMultiSNITLSAndEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	certA, keyA := generateSelfSignedCert(t, dir, "bia2host.com")
	certB, keyB := generateSelfSignedCert(t, dir, "ci.mitralhost.com")
	certWild, keyWild := generateSelfSignedCert(t, dir, "*.parsabr.com")
	certDef, keyDef := generateSelfSignedCert(t, dir, "default.example.com")

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:         "127.0.0.1:0",
		Token:            "multi-sni-token",
		Ports:            []string{"127.0.0.1:0=" + echoAddr},
		Nodelay:          true,
		KeepAlive:        10 * time.Second,
		Heartbeat:        200 * time.Millisecond,
		HeartbeatTimeout: 1 * time.Second,
		Spillover:        true,
		MuxCon:           8,
		MuxVersion:       2,
		Mode:             config.WSSMUX,
		TLSCertFile:      certDef,
		TLSKeyFile:       keyDef,
		TLSCerts: []config.TLSCertConfig{
			{SNI: "bia2host.com", Cert: certA, Key: keyA},
			{SNI: "ci.mitralhost.com", Cert: certB, Key: keyB},
			{SNI: "*.parsabr.com", Cert: certWild, Key: keyWild},
		},
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	tunnelAddr := srv.TunnelAddr()
	_, port, err := net.SplitHostPort(tunnelAddr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	// Verify per-SNI TLS certificate selection (exact, wildcard, and default fallback).
	for _, tc := range []struct {
		sni    string
		wantCN string
	}{
		{sni: "bia2host.com", wantCN: "bia2host.com"},
		{sni: "ci.mitralhost.com", wantCN: "ci.mitralhost.com"},
		{sni: "cp.parsabr.com", wantCN: "*.parsabr.com"},
		{sni: "unknown.example.com", wantCN: "default.example.com"},
	} {
		tlsConn, err := tls.Dial("tcp", tunnelAddr, &tls.Config{
			ServerName:         tc.sni,
			InsecureSkipVerify: true,
		})
		if err != nil {
			t.Fatalf("tls.Dial(%s): %v", tc.sni, err)
		}
		state := tlsConn.ConnectionState()
		_ = tlsConn.Close()
		if len(state.PeerCertificates) == 0 {
			t.Fatalf("no peer cert for SNI %s", tc.sni)
		}
		if gotCN := state.PeerCertificates[0].Subject.CommonName; gotCN != tc.wantCN {
			t.Fatalf("SNI %s served CN %q, want %q", tc.sni, gotCN, tc.wantCN)
		}
	}

	// Start a single wssmux client dialing BOTH SNIs via edge_ip=127.0.0.1 into the single server.
	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:             "multi-sni-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     100 * time.Millisecond,
		DialTimeOut:       3 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSSMUX,
		Paths: []config.ClientPathConfig{
			{
				Name:           "sni-bia2host",
				RemoteAddr:     "bia2host.com:" + port,
				EdgeIP:         "127.0.0.1",
				Priority:       1,
				Weight:         1,
				ConnectionPool: 2,
				MaxPool:        4,
			},
			{
				Name:           "sni-mitralhost",
				RemoteAddr:     "ci.mitralhost.com:" + port,
				EdgeIP:         "127.0.0.1",
				Priority:       1,
				Weight:         1,
				ConnectionPool: 2,
				MaxPool:        4,
			},
		},
	}, quietLogger())
	clnt.Start()

	waitFor(t, 5*time.Second, "both SNI paths up with measured heartbeat RTT", func() bool {
		rep := srv.PathStatus()
		p1, ok1 := findPath(rep, "sni-bia2host")
		p2, ok2 := findPath(rep, "sni-mitralhost")
		return ok1 && ok2 && p1.Up && p2.Up && p1.ActiveSessions >= 2 && p2.ActiveSessions >= 2 && p1.HasRTT && p2.HasRTT && p1.LastHeartbeatAgeMs >= 0 && p2.LastHeartbeatAgeMs >= 0
	})

	forwardAddr := srv.LocalAddrs()[0]
	for i := 0; i < 6; i++ {
		echoRoundTrip(t, forwardAddr, []byte(fmt.Sprintf("hello-multi-sni-%d", i)))
	}

	rep := srv.PathStatus()
	p1, _ := findPath(rep, "sni-bia2host")
	p2, _ := findPath(rep, "sni-mitralhost")
	if p1.TotalStreams == 0 || p2.TotalStreams == 0 {
		t.Fatalf("expected active-active distribution across both SNI paths, got p1=%d p2=%d", p1.TotalStreams, p2.TotalStreams)
	}
}

func TestPriorityWarmStandbyFailoverAndFailback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:         "127.0.0.1:0",
		Token:            "failover-token",
		Ports:            []string{"127.0.0.1:0=" + echoAddr},
		Nodelay:          true,
		KeepAlive:        10 * time.Second,
		Heartbeat:        150 * time.Millisecond,
		HeartbeatTimeout: 500 * time.Millisecond,
		Spillover:        true,
		ScaleCooldown:    50 * time.Millisecond,
		DecayInterval:    250 * time.Millisecond,
		MuxCon:           2,
		MuxVersion:       2,
		Mode:             config.WSMUX,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	proxyPrimary := newKillableProxy(t, srv.TunnelAddr())
	defer proxyPrimary.Stop()
	proxyStandby := newKillableProxy(t, srv.TunnelAddr())
	defer proxyStandby.Stop()

	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:             "failover-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     100 * time.Millisecond,
		MaxRetryInterval:  300 * time.Millisecond,
		DialTimeOut:       2 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSMUX,
		Paths: []config.ClientPathConfig{
			{
				Name:           "primary-ip1",
				RemoteAddr:     proxyPrimary.addr,
				Priority:       1,
				Weight:         1,
				ConnectionPool: 2,
				MaxPool:        4,
			},
			{
				Name:           "standby-ip2",
				RemoteAddr:     proxyStandby.addr,
				Priority:       2,
				Weight:         1,
				ConnectionPool: 1,
				MaxPool:        4,
			},
		},
	}, quietLogger())
	clnt.Start()

	// Wait for primary (2 sessions) and warm standby (1 session) to come up.
	waitFor(t, 5*time.Second, "primary and warm standby paths up", func() bool {
		rep := srv.PathStatus()
		p1, ok1 := findPath(rep, "primary-ip1")
		p2, ok2 := findPath(rep, "standby-ip2")
		return ok1 && ok2 && p1.Up && p2.Up && p1.ActiveSessions == 2 && p2.ActiveSessions == 1 && rep.ActivePriorityTier == 1
	})

	forwardAddr := srv.LocalAddrs()[0]

	// Traffic should stay strictly on priority 1 when not saturated.
	for i := 0; i < 8; i++ {
		echoRoundTrip(t, forwardAddr, []byte(fmt.Sprintf("primary-only-%d", i)))
	}
	rep := srv.PathStatus()
	p1, _ := findPath(rep, "primary-ip1")
	p2, _ := findPath(rep, "standby-ip2")
	if p1.TotalStreams != 8 || p2.TotalStreams != 0 {
		t.Fatalf("expected all 8 streams on primary-ip1 (got primary=%d standby=%d)", p1.TotalStreams, p2.TotalStreams)
	}

	// Kill primary path (hard disconnect) and verify instant failover to warm standby.
	proxyPrimary.Stop()

	waitFor(t, 3*time.Second, "primary-ip1 marked down and active tier switches to 2", func() bool {
		rep := srv.PathStatus()
		p1, ok1 := findPath(rep, "primary-ip1")
		return ok1 && !p1.Up && rep.ActivePriorityTier == 2
	})

	// Open 3 concurrent connections while standby initially has 1 session with MuxCon=2
	// so standby handles failover traffic AND scales up dynamically.
	var wg sync.WaitGroup
	holdReady := make(chan struct{})
	releaseHold := make(chan struct{})
	var heldCount atomic.Int32

	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			conn, err := net.DialTimeout("tcp", forwardAddr, 3*time.Second)
			if err != nil {
				t.Errorf("failover dial %d: %v", idx, err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			msg := []byte(fmt.Sprintf("standby-burst-%d", idx))
			if _, err := conn.Write(msg); err != nil {
				t.Errorf("failover write %d: %v", idx, err)
				return
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Errorf("failover read %d: %v", idx, err)
				return
			}
			if !bytes.Equal(got, msg) {
				t.Errorf("failover echo mismatch %d: got %q want %q", idx, got, msg)
			}
			if heldCount.Add(1) == 3 {
				close(holdReady)
			}
			<-releaseHold
		}(i)
	}

	select {
	case <-holdReady:
	case <-time.After(4 * time.Second):
		close(releaseHold)
		wg.Wait()
		t.Fatalf("timed out waiting for 3 concurrent failover streams on standby")
	}

	// Verify standby scaled up past its initial warm pool of 1.
	rep = srv.PathStatus()
	p2, _ = findPath(rep, "standby-ip2")
	if p2.ActiveSessions < 2 {
		t.Fatalf("expected standby-ip2 to scale up >= 2 sessions under burst, got %d", p2.ActiveSessions)
	}
	close(releaseHold)
	wg.Wait()

	// Verify /api/paths and /metrics endpoints report tier 2 during failover.
	rec := httptest.NewRecorder()
	srv.UsageMonitor().Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), `backhaul_active_priority_tier{role="server"} 2`) {
		t.Fatalf("expected active priority tier 2 in /metrics during failover:\n%s", rec.Body.String())
	}

	// Bring primary back up and verify automatic failback + standby pool decay back to 1.
	proxyPrimary.Start(t)

	waitFor(t, 5*time.Second, "primary-ip1 recovered and active tier back to 1", func() bool {
		rep := srv.PathStatus()
		p1, ok1 := findPath(rep, "primary-ip1")
		return ok1 && p1.Up && p1.ActiveSessions >= 2 && rep.ActivePriorityTier == 1
	})

	beforePrimary := func() uint64 {
		p, _ := findPath(srv.PathStatus(), "primary-ip1")
		return p.TotalStreams
	}()
	beforeStandby := func() uint64 {
		p, _ := findPath(srv.PathStatus(), "standby-ip2")
		return p.TotalStreams
	}()

	for i := 0; i < 4; i++ {
		echoRoundTrip(t, forwardAddr, []byte(fmt.Sprintf("failback-%d", i)))
	}

	rep = srv.PathStatus()
	p1, _ = findPath(rep, "primary-ip1")
	p2, _ = findPath(rep, "standby-ip2")
	if p1.TotalStreams != beforePrimary+4 || p2.TotalStreams != beforeStandby {
		t.Fatalf("expected failback streams on primary-ip1 only: primary %d->%d, standby %d->%d",
			beforePrimary, p1.TotalStreams, beforeStandby, p2.TotalStreams)
	}

	// Wait for idle standby sessions to decay back to its warm standby pool size (1).
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rep := srv.PathStatus()
		p2, ok := findPath(rep, "standby-ip2")
		if ok && p2.Up && p2.ActiveSessions == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if rep := srv.PathStatus(); func() bool {
		p2, ok := findPath(rep, "standby-ip2")
		return !ok || !p2.Up || p2.ActiveSessions != 1
	}() {
		t.Fatalf("standby-ip2 did not decay to 1:\nserver=%+v\nclient=%+v", srv.PathStatus(), clnt.PathStatus())
	}

	// Check client /api/paths JSON as well.
	cRec := httptest.NewRecorder()
	clnt.UsageMonitor().Handler().ServeHTTP(cRec, httptest.NewRequest(http.MethodGet, "/api/paths", nil))
	var clientRep web.PathStatusReport
	if err := json.Unmarshal(cRec.Body.Bytes(), &clientRep); err != nil {
		t.Fatalf("decode client /api/paths: %v", err)
	}
	if clientRep.Role != "client" || clientRep.ActivePriorityTier != 1 || len(clientRep.Paths) != 2 {
		t.Fatalf("unexpected client /api/paths report: %+v", clientRep)
	}
}

func TestSaturationSpilloverEnabledAndDisabled(t *testing.T) {
	runCase := func(t *testing.T, spillover bool) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		echoAddr := startEchoServer(t, ctx)

		srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
			BindAddr:         "127.0.0.1:0",
			Token:            "spillover-token",
			Ports:            []string{"127.0.0.1:0=" + echoAddr},
			Nodelay:          true,
			KeepAlive:        10 * time.Second,
			Heartbeat:        200 * time.Millisecond,
			HeartbeatTimeout: 1 * time.Second,
			Spillover:        spillover,
			ScaleCooldown:    10 * time.Second, // keep primary fixed at max_pool=1 for deterministic saturation
			MuxCon:           2,
			MuxVersion:       2,
			Mode:             config.WSMUX,
		}, quietLogger())
		if err := srv.StartWithError(); err != nil {
			t.Fatalf("server StartWithError: %v", err)
		}
		<-srv.Ready()

		clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
			Token:             "spillover-token",
			Nodelay:           true,
			KeepAlive:         10 * time.Second,
			RetryInterval:     100 * time.Millisecond,
			DialTimeOut:       2 * time.Second,
			ReplenishInterval: 100 * time.Millisecond,
			MuxVersion:        2,
			Mode:              config.WSMUX,
			Paths: []config.ClientPathConfig{
				{
					Name:           "tier1",
					RemoteAddr:     srv.TunnelAddr(),
					Priority:       1,
					Weight:         1,
					ConnectionPool: 1,
					MaxPool:        1,
				},
				{
					Name:           "tier2",
					RemoteAddr:     srv.TunnelAddr(),
					Priority:       2,
					Weight:         1,
					ConnectionPool: 1,
					MaxPool:        2,
				},
			},
		}, quietLogger())
		clnt.Start()

		waitFor(t, 5*time.Second, "tier1 and tier2 up", func() bool {
			rep := srv.PathStatus()
			p1, ok1 := findPath(rep, "tier1")
			p2, ok2 := findPath(rep, "tier2")
			return ok1 && ok2 && p1.Up && p2.Up
		})

		forwardAddr := srv.LocalAddrs()[0]

		// Saturate tier1 (1 session * MuxCon 2 = 2 active streams).
		held := make([]net.Conn, 0, 2)
		for i := 0; i < 2; i++ {
			c, err := net.DialTimeout("tcp", forwardAddr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial hold %d: %v", i, err)
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			msg := []byte(fmt.Sprintf("hold-%d", i))
			if _, err := c.Write(msg); err != nil {
				t.Fatalf("write hold %d: %v", i, err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Fatalf("read hold %d: %v", i, err)
			}
			held = append(held, c)
		}
		defer func() {
			for _, c := range held {
				_ = c.Close()
			}
		}()

		waitFor(t, 2*time.Second, "tier1 saturated at 2 active streams", func() bool {
			p1, _ := findPath(srv.PathStatus(), "tier1")
			return p1.ActiveStreams == 2
		})

		if spillover {
			// With spillover=true, a 3rd connection succeeds immediately via tier2.
			echoRoundTrip(t, forwardAddr, []byte("spilled-to-tier2"))
			p2, _ := findPath(srv.PathStatus(), "tier2")
			if p2.TotalStreams != 1 {
				t.Fatalf("expected 1 spilled stream on tier2, got %d", p2.TotalStreams)
			}
		} else {
			// With spillover=false, a 3rd connection waits until a tier1 slot frees and NEVER uses tier2.
			done := make(chan error, 1)
			go func() {
				c, err := net.DialTimeout("tcp", forwardAddr, 2*time.Second)
				if err != nil {
					done <- err
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				msg := []byte("wait-for-tier1")
				if _, err := c.Write(msg); err != nil {
					done <- err
					return
				}
				got := make([]byte, len(msg))
				if _, err := io.ReadFull(c, got); err != nil {
					done <- err
					return
				}
				if !bytes.Equal(got, msg) {
					done <- fmt.Errorf("mismatch: %q", got)
					return
				}
				done <- nil
			}()

			time.Sleep(200 * time.Millisecond)
			p2, _ := findPath(srv.PathStatus(), "tier2")
			if p2.TotalStreams != 0 {
				t.Fatalf("expected 0 streams on tier2 when spillover=false, got %d", p2.TotalStreams)
			}

			// Release one tier1 connection -> waiting 3rd connection completes on tier1.
			_ = held[0].Close()
			if err := <-done; err != nil {
				t.Fatalf("3rd connection failed after tier1 slot freed: %v", err)
			}
			p2, _ = findPath(srv.PathStatus(), "tier2")
			if p2.TotalStreams != 0 {
				t.Fatalf("expected tier2 still unused when spillover=false, got %d", p2.TotalStreams)
			}
		}
	}

	t.Run("SpilloverTrue", func(t *testing.T) { runCase(t, true) })
	t.Run("SpilloverFalse", func(t *testing.T) { runCase(t, false) })
}

// blackholeProxy forwards bytes normally until Freeze() is called, after which
// it holds all TCP sockets open while silently dropping traffic (no FIN/RST),
// simulating a firewall blackhole.
type blackholeProxy struct {
	targetAddr string
	addr       string

	frozen     atomic.Bool
	mu         sync.Mutex
	ln         net.Listener
	conns      []net.Conn
	unfreezeCh chan struct{}
}

func newBlackholeProxy(t *testing.T, targetAddr string) *blackholeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("blackholeProxy listen: %v", err)
	}
	p := &blackholeProxy{
		targetAddr: targetAddr,
		addr:       ln.Addr().String(),
		ln:         ln,
		unfreezeCh: make(chan struct{}),
	}
	go p.acceptLoop(ln)
	return p
}

func (p *blackholeProxy) Freeze() {
	p.frozen.Store(true)
}

func (p *blackholeProxy) Close() {
	p.mu.Lock()
	ln := p.ln
	p.ln = nil
	conns := append([]net.Conn(nil), p.conns...)
	p.conns = nil
	p.mu.Unlock()
	select {
	case <-p.unfreezeCh:
	default:
		close(p.unfreezeCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (p *blackholeProxy) acceptLoop(ln net.Listener) {
	for {
		src, err := ln.Accept()
		if err != nil {
			return
		}
		if p.frozen.Load() {
			// Hold connection open without forwarding to simulate blackhole.
			p.mu.Lock()
			p.conns = append(p.conns, src)
			p.mu.Unlock()
			continue
		}
		dst, err := net.DialTimeout("tcp", p.targetAddr, 2*time.Second)
		if err != nil {
			_ = src.Close()
			continue
		}
		p.mu.Lock()
		p.conns = append(p.conns, src, dst)
		p.mu.Unlock()

		pump := func(w, r net.Conn) {
			buf := make([]byte, 4096)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					if p.frozen.Load() {
						// Drop packets silently and block until proxy closes.
						<-p.unfreezeCh
						return
					}
					if _, werr := w.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}
		go func() {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); pump(dst, src) }()
			go func() { defer wg.Done(); pump(src, dst) }()
			wg.Wait()
			_ = src.Close()
			_ = dst.Close()
		}()
	}
}

func TestSilentBlackholeHeartbeatTimeoutFailover(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:         "127.0.0.1:0",
		Token:            "blackhole-token",
		Ports:            []string{"127.0.0.1:0=" + echoAddr},
		Nodelay:          true,
		KeepAlive:        10 * time.Second,
		Heartbeat:        120 * time.Millisecond,
		HeartbeatTimeout: 400 * time.Millisecond,
		Spillover:        true,
		MuxCon:           8,
		MuxVersion:       2,
		Mode:             config.WSMUX,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	bhProxy := newBlackholeProxy(t, srv.TunnelAddr())
	defer bhProxy.Close()

	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:             "blackhole-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     150 * time.Millisecond,
		DialTimeOut:       1 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSMUX,
		Paths: []config.ClientPathConfig{
			{Name: "primary-bh", RemoteAddr: bhProxy.addr, Priority: 1, Weight: 1, ConnectionPool: 1, MaxPool: 2},
			{Name: "standby-ok", RemoteAddr: srv.TunnelAddr(), Priority: 2, Weight: 1, ConnectionPool: 1, MaxPool: 2},
		},
	}, quietLogger())
	clnt.Start()

	waitFor(t, 5*time.Second, "both paths up", func() bool {
		rep := srv.PathStatus()
		p1, ok1 := findPath(rep, "primary-bh")
		p2, ok2 := findPath(rep, "standby-ok")
		return ok1 && ok2 && p1.Up && p2.Up && rep.ActivePriorityTier == 1
	})

	forwardAddr := srv.LocalAddrs()[0]
	echoRoundTrip(t, forwardAddr, []byte("before-blackhole"))

	// Silently blackhole primary (TCP sockets remain open, zero packets pass).
	bhProxy.Freeze()

	// Heartbeat timeout (400ms) must detect the silent drop quickly, evict zombie
	// sessions on the blackholed path, and fail over to tier 2.
	waitFor(t, 2*time.Second, "primary-bh marked down with zombie sessions evicted", func() bool {
		rep := srv.PathStatus()
		p1, ok1 := findPath(rep, "primary-bh")
		return ok1 && !p1.ControlUp && !p1.Up && p1.ActiveSessions == 0 && rep.ActivePriorityTier == 2
	})

	// New connections must succeed immediately via standby-ok without hanging on the blackholed primary.
	echoRoundTrip(t, forwardAddr, []byte("after-blackhole"))
	p2, _ := findPath(srv.PathStatus(), "standby-ok")
	if p2.TotalStreams < 1 {
		t.Fatalf("expected standby-ok to serve post-blackhole stream, got %d", p2.TotalStreams)
	}
}

func TestWeightedActiveActiveDistribution(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:         "127.0.0.1:0",
		Token:            "weight-token",
		Ports:            []string{"127.0.0.1:0=" + echoAddr},
		Nodelay:          true,
		KeepAlive:        10 * time.Second,
		Heartbeat:        200 * time.Millisecond,
		HeartbeatTimeout: 1 * time.Second,
		Spillover:        true,
		MuxCon:           16,
		MuxVersion:       2,
		Mode:             config.WSMUX,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:             "weight-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     100 * time.Millisecond,
		DialTimeOut:       2 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSMUX,
		Paths: []config.ClientPathConfig{
			{Name: "heavy", RemoteAddr: srv.TunnelAddr(), Priority: 1, Weight: 3, ConnectionPool: 2, MaxPool: 4},
			{Name: "light", RemoteAddr: srv.TunnelAddr(), Priority: 1, Weight: 1, ConnectionPool: 2, MaxPool: 4},
		},
	}, quietLogger())
	clnt.Start()

	waitFor(t, 5*time.Second, "heavy and light up", func() bool {
		rep := srv.PathStatus()
		p1, ok1 := findPath(rep, "heavy")
		p2, ok2 := findPath(rep, "light")
		return ok1 && ok2 && p1.Up && p2.Up
	})

	forwardAddr := srv.LocalAddrs()[0]
	held := make([]net.Conn, 0, 8)
	for i := 0; i < 8; i++ {
		c, err := net.DialTimeout("tcp", forwardAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		msg := []byte(fmt.Sprintf("w-%d", i))
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()

	rep := srv.PathStatus()
	heavy, _ := findPath(rep, "heavy")
	light, _ := findPath(rep, "light")
	if heavy.TotalStreams != 6 || light.TotalStreams != 2 {
		t.Fatalf("expected 3:1 weighted split (6:2), got heavy=%d light=%d", heavy.TotalStreams, light.TotalStreams)
	}
}

func TestClientRestartEvictsStaleSessions(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:         "127.0.0.1:0",
		Token:            "restart-token",
		Ports:            []string{"127.0.0.1:0=" + echoAddr},
		Nodelay:          true,
		KeepAlive:        10 * time.Second,
		Heartbeat:        200 * time.Millisecond,
		HeartbeatTimeout: 1 * time.Second,
		Spillover:        true,
		MuxCon:           8,
		MuxVersion:       2,
		Mode:             config.WSMUX,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	c1Ctx, c1Cancel := context.WithCancel(ctx)
	c1 := clienttransport.NewWSMuxClient(c1Ctx, &clienttransport.WsMuxConfig{
		Token:             "restart-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     100 * time.Millisecond,
		DialTimeOut:       2 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSMUX,
		Paths: []config.ClientPathConfig{
			{Name: "p1", RemoteAddr: srv.TunnelAddr(), Priority: 1, Weight: 1, ConnectionPool: 2, MaxPool: 4},
		},
	}, quietLogger())
	c1.Start()

	waitFor(t, 5*time.Second, "client 1 up with 2 sessions", func() bool {
		p, ok := findPath(srv.PathStatus(), "p1")
		return ok && p.Up && p.ActiveSessions == 2
	})

	// Start client 2 on the same path name while client 1 is still alive;
	// server must evict client 1's sessions BEFORE c1Cancel() is called.
	c2 := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:             "restart-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     100 * time.Millisecond,
		DialTimeOut:       2 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSMUX,
		Paths: []config.ClientPathConfig{
			{Name: "p1", RemoteAddr: srv.TunnelAddr(), Priority: 1, Weight: 1, ConnectionPool: 1, MaxPool: 2},
		},
	}, quietLogger())
	c2.Start()

	waitFor(t, 5*time.Second, "server evicts live client 1 sessions in favor of client 2", func() bool {
		p, ok := findPath(srv.PathStatus(), "p1")
		return ok && p.Up && p.ActiveSessions == 1
	})
	c1Cancel()

	echoRoundTrip(t, srv.LocalAddrs()[0], []byte("after-client-restart"))
}

func TestWSSMuxTLSConfigValidationAndStrictSNI(t *testing.T) {
	dir := t.TempDir()
	certA, keyA := generateSelfSignedCert(t, dir, "only.parsabr.com")

	// Missing all certs
	ctx := context.Background()
	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr: "127.0.0.1:0",
		Mode:     config.WSSMUX,
	}, quietLogger())
	if err := srv.StartWithError(); err == nil {
		t.Fatalf("expected error when no TLS certs configured")
	}

	// Duplicate SNI
	srvDup := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr: "127.0.0.1:0",
		Mode:     config.WSSMUX,
		TLSCerts: []config.TLSCertConfig{
			{SNI: "only.parsabr.com", Cert: certA, Key: keyA},
			{SNI: "ONLY.PARSABR.COM", Cert: certA, Key: keyA},
		},
	}, quietLogger())
	if err := srvDup.StartWithError(); err == nil {
		t.Fatalf("expected error for duplicate SNI (case-insensitive)")
	}

	// SNI-only server without default cert accepts matching SNI and rejects unmatched SNI
	runCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvStrict := servertransport.NewWSMuxServer(runCtx, &servertransport.WsMuxConfig{
		BindAddr: "127.0.0.1:0",
		Mode:     config.WSSMUX,
		TLSCerts: []config.TLSCertConfig{
			{SNI: "only.parsabr.com", Cert: certA, Key: keyA},
		},
	}, quietLogger())
	if err := srvStrict.StartWithError(); err != nil {
		t.Fatalf("strict SNI StartWithError: %v", err)
	}
	<-srvStrict.Ready()

	goodConn, err := tls.Dial("tcp", srvStrict.TunnelAddr(), &tls.Config{
		ServerName:         "only.parsabr.com",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("expected matching SNI handshake to succeed: %v", err)
	}
	_ = goodConn.Close()

	badConn, err := tls.Dial("tcp", srvStrict.TunnelAddr(), &tls.Config{
		ServerName:         "wrong.example.com",
		InsecureSkipVerify: true,
	})
	if err == nil {
		_ = badConn.Close()
		t.Fatalf("expected unmatched SNI without default cert to fail TLS handshake")
	}
}

func TestWSSMuxBlackholeUnderBulkTrafficDoesNotDeadlock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	certFile, keyFile := generateSelfSignedCert(t, dir, "bh.parsabr.com")

	// Start a discard sink backend so bulk writes fill the tunnel TCP send buffer quickly.
	sinkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("sink listen: %v", err)
	}
	defer sinkLn.Close()
	go func() {
		for {
			c, err := sinkLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:         "127.0.0.1:0",
		Token:            "tls-bh-token",
		Ports:            []string{"127.0.0.1:0=" + sinkLn.Addr().String(), "127.0.0.1:0=" + echoAddr},
		Nodelay:          true,
		KeepAlive:        10 * time.Second,
		Heartbeat:        120 * time.Millisecond,
		HeartbeatTimeout: 400 * time.Millisecond,
		Spillover:        true,
		MuxCon:           8,
		MuxVersion:       2,
		Mode:             config.WSSMUX,
		TLSCertFile:      certFile,
		TLSKeyFile:       keyFile,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	bhProxy := newBlackholeProxy(t, srv.TunnelAddr())
	defer bhProxy.Close()

	_, bhPort, _ := net.SplitHostPort(bhProxy.addr)
	_, srvPort, _ := net.SplitHostPort(srv.TunnelAddr())

	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:             "tls-bh-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     150 * time.Millisecond,
		DialTimeOut:       1 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSSMUX,
		Paths: []config.ClientPathConfig{
			{Name: "tls-primary", RemoteAddr: "bh.parsabr.com:" + bhPort, EdgeIP: "127.0.0.1", Priority: 1, Weight: 1, ConnectionPool: 1, MaxPool: 2},
			{Name: "tls-standby", RemoteAddr: "bh.parsabr.com:" + srvPort, EdgeIP: "127.0.0.1", Priority: 2, Weight: 1, ConnectionPool: 1, MaxPool: 2},
		},
	}, quietLogger())
	clnt.Start()

	waitFor(t, 5*time.Second, "both TLS paths up", func() bool {
		rep := srv.PathStatus()
		p1, ok1 := findPath(rep, "tls-primary")
		p2, ok2 := findPath(rep, "tls-standby")
		return ok1 && ok2 && p1.Up && p2.Up && rep.ActivePriorityTier == 1
	})

	addrs := srv.LocalAddrs()
	sinkForwardAddr, echoForwardAddr := addrs[0], addrs[1]

	// Freeze the primary TLS path, then blast >4 MiB over it to wedge tls.Conn.Write().
	bulkConn, err := net.DialTimeout("tcp", sinkForwardAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial sink forward: %v", err)
	}
	defer bulkConn.Close()

	bhProxy.Freeze()

	chunk := bytes.Repeat([]byte("A"), 64*1024)
	bulkDone := make(chan struct{})
	go func() {
		defer close(bulkDone)
		_ = bulkConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		for i := 0; i < 96; i++ {
			if _, err := bulkConn.Write(chunk); err != nil {
				return
			}
		}
	}()

	// Despite blocked tls.Conn.Write holding out.Lock(), ForceClose must evict
	// tls-primary promptly on HeartbeatTimeout without deadlocking.
	waitFor(t, 3*time.Second, "tls-primary evicted under bulk blackhole and tier 2 active", func() bool {
		rep := srv.PathStatus()
		p1, ok1 := findPath(rep, "tls-primary")
		return ok1 && !p1.Up && p1.ActiveSessions == 0 && rep.ActivePriorityTier == 2
	})

	echoRoundTrip(t, echoForwardAddr, []byte("tls-standby-ok"))
	_ = bulkConn.Close()
	<-bulkDone
}

// switchableProxy can freeze existing sockets into a blackhole while later
// routing newly dialed connections normally (simulating a NAT/relay rotation
// where old 5-tuples are silently dropped while new dials succeed).
type switchableProxy struct {
	targetAddr string
	addr       string

	mu      sync.Mutex
	ln      net.Listener
	gen     int
	frozen  map[int]bool
	conns   []net.Conn
	closeCh chan struct{}
}

func newSwitchableProxy(t *testing.T, targetAddr string) *switchableProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("switchableProxy listen: %v", err)
	}
	p := &switchableProxy{
		targetAddr: targetAddr,
		addr:       ln.Addr().String(),
		ln:         ln,
		frozen:     make(map[int]bool),
		closeCh:    make(chan struct{}),
	}
	go p.acceptLoop(ln)
	return p
}

// RotateBlackhole silently freezes all currently established connections while
// allowing new connections dialed afterward to flow normally.
func (p *switchableProxy) RotateBlackhole() {
	p.mu.Lock()
	p.frozen[p.gen] = true
	p.gen++
	p.mu.Unlock()
}

func (p *switchableProxy) isFrozen(gen int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.frozen[gen]
}

func (p *switchableProxy) Close() {
	p.mu.Lock()
	ln := p.ln
	p.ln = nil
	conns := append([]net.Conn(nil), p.conns...)
	p.conns = nil
	p.mu.Unlock()
	select {
	case <-p.closeCh:
	default:
		close(p.closeCh)
	}
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (p *switchableProxy) acceptLoop(ln net.Listener) {
	for {
		src, err := ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		connGen := p.gen
		p.mu.Unlock()

		dst, err := net.DialTimeout("tcp", p.targetAddr, 2*time.Second)
		if err != nil {
			_ = src.Close()
			continue
		}
		p.mu.Lock()
		p.conns = append(p.conns, src, dst)
		p.mu.Unlock()

		pump := func(w, r net.Conn) {
			buf := make([]byte, 4096)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					if p.isFrozen(connGen) {
						<-p.closeCh
						return
					}
					if _, werr := w.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		}
		go func() {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); pump(dst, src) }()
			go func() { defer wg.Done(); pump(src, dst) }()
			wg.Wait()
			_ = src.Close()
			_ = dst.Close()
		}()
	}
}

func TestSameClientIDReconnectAfterBlackholeEvictsZombies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:         "127.0.0.1:0",
		Token:            "epoch-token",
		Ports:            []string{"127.0.0.1:0=" + echoAddr},
		Nodelay:          true,
		KeepAlive:        10 * time.Second,
		Heartbeat:        120 * time.Millisecond,
		HeartbeatTimeout: 400 * time.Millisecond,
		Spillover:        true,
		MuxCon:           8,
		MuxVersion:       2,
		Mode:             config.WSMUX,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	rotProxy := newSwitchableProxy(t, srv.TunnelAddr())
	defer rotProxy.Close()

	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:             "epoch-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     100 * time.Millisecond,
		DialTimeOut:       2 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSMUX,
		Paths: []config.ClientPathConfig{
			{Name: "mlv-rot", RemoteAddr: rotProxy.addr, Priority: 1, Weight: 1, ConnectionPool: 2, MaxPool: 4},
		},
	}, quietLogger())
	clnt.Start()

	waitFor(t, 5*time.Second, "mlv-rot initially up with 2 sessions", func() bool {
		p, ok := findPath(srv.PathStatus(), "mlv-rot")
		return ok && p.Up && p.ActiveSessions == 2
	})

	forwardAddr := srv.LocalAddrs()[0]
	echoRoundTrip(t, forwardAddr, []byte("before-rotation"))

	// Silently freeze all existing TCP sockets (old Mullvad relay) while allowing
	// newly dialed connections (new Mullvad relay) to succeed immediately.
	rotProxy.RotateBlackhole()

	// Wait for client timeout + epoch bump + fresh reconnect. Old-epoch zombie
	// sessions must be evicted so only the 2 fresh sessions remain.
	waitFor(t, 4*time.Second, "mlv-rot recovered with fresh epoch and exactly 2 live sessions", func() bool {
		p, ok := findPath(srv.PathStatus(), "mlv-rot")
		return ok && p.Up && p.ActiveSessions == 2 && p.HeartbeatErrors >= 1
	})

	// All 6 sequential echo requests must succeed without hitting any dead zombie session.
	for i := 0; i < 6; i++ {
		echoRoundTrip(t, forwardAddr, []byte(fmt.Sprintf("after-rotation-%d", i)))
	}
	p, _ := findPath(srv.PathStatus(), "mlv-rot")
	if p.OpenErrors != 0 {
		t.Fatalf("expected 0 OpenErrors after epoch zombie eviction, got %d", p.OpenErrors)
	}
}

func TestServerCoordinatedDecayDoesNotDropActiveStreams(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:         "127.0.0.1:0",
		Token:            "decay-token",
		Ports:            []string{"127.0.0.1:0=" + echoAddr},
		Nodelay:          true,
		KeepAlive:        10 * time.Second,
		Heartbeat:        200 * time.Millisecond,
		HeartbeatTimeout: 1 * time.Second,
		Spillover:        true,
		ScaleCooldown:    50 * time.Millisecond,
		DecayInterval:    200 * time.Millisecond,
		MuxCon:           2,
		MuxVersion:       2,
		Mode:             config.WSMUX,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:             "decay-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     100 * time.Millisecond,
		DialTimeOut:       2 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSMUX,
		Paths: []config.ClientPathConfig{
			{Name: "p1", RemoteAddr: srv.TunnelAddr(), Priority: 1, Weight: 1, ConnectionPool: 1, MaxPool: 4},
		},
	}, quietLogger())
	clnt.Start()

	waitFor(t, 5*time.Second, "p1 up with 1 baseline session", func() bool {
		p, ok := findPath(srv.PathStatus(), "p1")
		return ok && p.Up && p.ActiveSessions == 1
	})

	forwardAddr := srv.LocalAddrs()[0]

	// Open 3 concurrent long-lived connections so p1 scales up to >=2 sessions.
	held := make([]net.Conn, 0, 3)
	for i := 0; i < 3; i++ {
		c, err := net.DialTimeout("tcp", forwardAddr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		msg := []byte(fmt.Sprintf("live-%d", i))
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("read %d: %v", i, err)
		}
		held = append(held, c)
	}

	// Hold streams across several DecayInterval ticks and verify none are dropped.
	time.Sleep(600 * time.Millisecond)
	for i, c := range held {
		msg := []byte(fmt.Sprintf("still-alive-%d", i))
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("active stream %d dropped during decay ticks: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("active stream %d read failed after decay ticks: %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("active stream %d mismatch", i)
		}
	}

	// Close all streams -> server must drain surplus idle sessions cleanly back to 1.
	for _, c := range held {
		_ = c.Close()
	}

	waitFor(t, 5*time.Second, "p1 drains back to baseline 1 session when idle", func() bool {
		p, ok := findPath(srv.PathStatus(), "p1")
		return ok && p.Up && p.ActiveSessions == 1 && p.ActiveStreams == 0
	})
}

func TestWSMuxIPv6EdgeIPAndLoopbackBind(t *testing.T) {
	// Skip gracefully if IPv6 loopback is unavailable in the container/host.
	probeLn, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	_ = probeLn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:         "[::1]:0",
		Token:            "ipv6-token",
		Ports:            []string{"127.0.0.1:0=" + echoAddr},
		Nodelay:          true,
		KeepAlive:        10 * time.Second,
		Heartbeat:        200 * time.Millisecond,
		HeartbeatTimeout: 1 * time.Second,
		Spillover:        true,
		MuxCon:           8,
		MuxVersion:       2,
		Mode:             config.WSMUX,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	_, port, err := net.SplitHostPort(srv.TunnelAddr())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}

	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:             "ipv6-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     100 * time.Millisecond,
		DialTimeOut:       2 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSMUX,
		Paths: []config.ClientPathConfig{
			{
				Name:           "v6-edge",
				RemoteAddr:     "parsabr.example.com:" + port,
				EdgeIP:         "::1",
				BindIface:      "::1",
				Priority:       1,
				Weight:         1,
				ConnectionPool: 1,
				MaxPool:        2,
			},
		},
	}, quietLogger())
	clnt.Start()

	waitFor(t, 5*time.Second, "v6-edge path up", func() bool {
		p, ok := findPath(srv.PathStatus(), "v6-edge")
		return ok && p.Up && p.HasRTT
	})

	echoRoundTrip(t, srv.LocalAddrs()[0], []byte("hello-over-ipv6-edge-ip"))
}

// wedgableTunnelProxy forwards /channel normally and allows tests to wedge
// individual /tunnel TCP connections in-place (keeping TCP sockets ESTABLISHED
// while dropping all forwarded bytes in both directions so smux OpenStream and
// SendBinaryString still succeed locally on the server, exactly mimicking a
// wedged TCP flow stuck in RTO backoff).
type wedgableTunnel struct {
	wedged atomic.Bool
	closed atomic.Bool
}

type wedgableTunnelProxy struct {
	targetAddr string
	addr       string
	ln         net.Listener

	mu      sync.Mutex
	tunnels []*wedgableTunnel
}

func newWedgableTunnelProxy(t *testing.T, targetAddr string) *wedgableTunnelProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("wedgableTunnelProxy listen: %v", err)
	}
	p := &wedgableTunnelProxy{
		targetAddr: targetAddr,
		addr:       ln.Addr().String(),
		ln:         ln,
	}
	t.Cleanup(func() { _ = ln.Close() })
	go p.acceptLoop()
	return p
}

func (p *wedgableTunnelProxy) acceptLoop() {
	for {
		src, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handleConn(src)
	}
}

func (p *wedgableTunnelProxy) handleConn(src net.Conn) {
	dst, err := net.DialTimeout("tcp", p.targetAddr, 2*time.Second)
	if err != nil {
		_ = src.Close()
		return
	}

	firstBuf := make([]byte, 4096)
	n, err := src.Read(firstBuf)
	if err != nil {
		_ = src.Close()
		_ = dst.Close()
		return
	}
	if _, err := dst.Write(firstBuf[:n]); err != nil {
		_ = src.Close()
		_ = dst.Close()
		return
	}

	var tun *wedgableTunnel
	if bytes.HasPrefix(firstBuf[:n], []byte("GET /tunnel")) {
		tun = &wedgableTunnel{}
		p.mu.Lock()
		p.tunnels = append(p.tunnels, tun)
		p.mu.Unlock()
	}

	copyDir := func(from, to net.Conn) {
		buf := make([]byte, 16*1024)
		for {
			nr, rerr := from.Read(buf)
			if nr > 0 {
				if tun == nil || !tun.wedged.Load() {
					if _, werr := to.Write(buf[:nr]); werr != nil {
						break
					}
				}
			}
			if rerr != nil {
				break
			}
		}
		if tun != nil {
			tun.closed.Store(true)
		}
		_ = from.Close()
		_ = to.Close()
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyDir(src, dst)
	}()
	go func() {
		defer wg.Done()
		copyDir(dst, src)
	}()
	wg.Wait()
}

func (p *wedgableTunnelProxy) WedgeTunnel(index int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if index < 0 || index >= len(p.tunnels) {
		return false
	}
	p.tunnels[index].wedged.Store(true)
	return true
}

func (p *wedgableTunnelProxy) TunnelClosed(index int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if index < 0 || index >= len(p.tunnels) {
		return false
	}
	return p.tunnels[index].closed.Load()
}

func (p *wedgableTunnelProxy) TotalTunnels() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.tunnels)
}

func tryEchoRoundTrip(addr string, payload []byte, timeout time.Duration) error {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("echo mismatch: got %q want %q", got, payload)
	}
	return nil
}

func TestWSMuxWedgedSessionDoesNotPinSequentialStreamsAndEvicts(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:             "127.0.0.1:0",
		Token:                "wedge-token",
		Ports:                []string{"127.0.0.1:0=" + echoAddr},
		Nodelay:              true,
		KeepAlive:            10 * time.Second,
		Heartbeat:            200 * time.Millisecond,
		HeartbeatTimeout:     2 * time.Second,
		Spillover:            true,
		MuxCon:               8,
		MuxVersion:           2,
		Mode:                 config.WSMUX,
		StallThreshold:       120 * time.Millisecond,
		StallCooldown:        250 * time.Millisecond,
		MaxStallsBeforeEvict: 2,
		HealthProbeInterval:  100 * time.Millisecond,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	proxy := newWedgableTunnelProxy(t, srv.TunnelAddr())

	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:             "wedge-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     100 * time.Millisecond,
		DialTimeOut:       2 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSMUX,
		Paths: []config.ClientPathConfig{
			{
				Name:           "main",
				RemoteAddr:     proxy.addr,
				Priority:       1,
				Weight:         1,
				ConnectionPool: 3,
				MaxPool:        6,
			},
		},
	}, quietLogger())
	clnt.Start()

	waitFor(t, 5*time.Second, "main path up with 3 sessions", func() bool {
		p, ok := findPath(srv.PathStatus(), "main")
		return ok && p.Up && p.ActiveSessions == 3 && proxy.TotalTunnels() == 3
	})

	forwardAddr := srv.LocalAddrs()[0]

	// Wedge tunnel #0 (the earliest session at index 0 in p.sessions).
	if !proxy.WedgeTunnel(0) {
		t.Fatalf("failed to wedge tunnel 0")
	}

	// Open 2 long-lived active streams on the healthy sessions so healthy sessions
	// carry activeStreams >= 1 while wedged tunnel #0 sits at activeStreams == 0
	// (the exact condition that turned v0.8.0's min-activeStreams scheduler into a blackhole magnet).
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for attempt := 0; attempt < 8 && len(held) < 2; attempt++ {
		c, err := net.DialTimeout("tcp", forwardAddr, 500*time.Millisecond)
		if err != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(250 * time.Millisecond))
		msg := []byte("hold-live-stream")
		if _, err := c.Write(msg); err != nil {
			_ = c.Close()
			continue
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil {
			_ = c.Close()
			continue
		}
		_ = c.SetDeadline(time.Time{})
		held = append(held, c)
	}
	if len(held) < 2 {
		t.Fatalf("expected to establish 2 live streams on healthy sessions, got %d", len(held))
	}

	// Run sequential probes with short timeouts: unlike v0.8.0 (where 0/6 would
	// succeed because every probe pinned to wedged session 0), sequential probes
	// must distribute across the healthy sessions and mostly succeed immediately.
	successes := 0
	for i := 0; i < 6; i++ {
		if err := tryEchoRoundTrip(forwardAddr, []byte(fmt.Sprintf("seq-probe-%d", i)), 250*time.Millisecond); err == nil {
			successes++
		}
	}
	if successes < 4 {
		t.Fatalf("expected at least 4/6 sequential probes to succeed while session 0 is wedged, got %d/6", successes)
	}

	// Continue sending probes across cooldown windows until wedged tunnel #0 hits
	// its consecutive stall limit, gets evicted by the server, and is replenished
	// by the client with a fresh healthy tunnel session (#4).
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) && !proxy.TunnelClosed(0) {
		_ = tryEchoRoundTrip(forwardAddr, []byte("drive-eviction"), 220*time.Millisecond)
		time.Sleep(120 * time.Millisecond)
	}
	if !proxy.TunnelClosed(0) {
		t.Fatalf("expected wedged tunnel 0 to be evicted and force-closed by the server")
	}

	waitFor(t, 5*time.Second, "client replenishes evicted wedged session with fresh tunnel", func() bool {
		p, ok := findPath(srv.PathStatus(), "main")
		return ok && p.Up && p.ActiveSessions >= 3 && proxy.TotalTunnels() >= 4
	})

	// Once replaced, 100% of sequential probes must succeed cleanly.
	for i := 0; i < 6; i++ {
		if err := tryEchoRoundTrip(forwardAddr, []byte(fmt.Sprintf("post-heal-%d", i)), 2*time.Second); err != nil {
			t.Fatalf("post-heal sequential probe %d failed: %v", i, err)
		}
	}
}

func TestWSMuxHealthySessionNotEvictedByFalsePositives(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t, ctx)

	// Allocate and immediately close a TCP port so remote dials get fast ECONNREFUSED.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen unused port: %v", err)
	}
	refusedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	// Start a backend that accepts TCP, reads incoming bytes, and never replies.
	silentLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen silent backend: %v", err)
	}
	defer silentLn.Close()
	go func() {
		for {
			c, err := silentLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:             "127.0.0.1:0",
		Token:                "fp-token",
		Ports:                []string{"127.0.0.1:0=" + echoAddr, "127.0.0.1:0=" + refusedAddr, "127.0.0.1:0=" + silentLn.Addr().String()},
		Nodelay:              true,
		KeepAlive:            10 * time.Second,
		Heartbeat:            200 * time.Millisecond,
		HeartbeatTimeout:     2 * time.Second,
		Spillover:            true,
		MuxCon:               8,
		MuxVersion:           2,
		Mode:                 config.WSMUX,
		StallThreshold:       120 * time.Millisecond,
		StallCooldown:        200 * time.Millisecond,
		MaxStallsBeforeEvict: 2,
		HealthProbeInterval:  100 * time.Millisecond,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	proxy := newWedgableTunnelProxy(t, srv.TunnelAddr())

	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:             "fp-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     100 * time.Millisecond,
		DialTimeOut:       2 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSMUX,
		Paths: []config.ClientPathConfig{
			{
				Name:           "single",
				RemoteAddr:     proxy.addr,
				Priority:       1,
				Weight:         1,
				ConnectionPool: 1,
				MaxPool:        2,
			},
		},
	}, quietLogger())
	clnt.Start()

	waitFor(t, 5*time.Second, "single session up", func() bool {
		p, ok := findPath(srv.PathStatus(), "single")
		return ok && p.Up && p.ActiveSessions == 1 && proxy.TotalTunnels() == 1
	})

	addrs := srv.LocalAddrs()
	echoFwd, refusedFwd, silentFwd := addrs[0], addrs[1], addrs[2]

	// 1. Fast remote connection refused (EOF from remote peer) must not evict the session.
	for i := 0; i < 4; i++ {
		c, err := net.DialTimeout("tcp", refusedFwd, 2*time.Second)
		if err != nil {
			t.Fatalf("dial refused port: %v", err)
		}
		_, _ = c.Write([]byte("ping"))
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 16)
		_, _ = c.Read(buf)
		_ = c.Close()
	}

	// 2. Idle disconnects (0 bytes sent by caller, closed after StallThreshold) must not evict.
	for i := 0; i < 3; i++ {
		c, err := net.DialTimeout("tcp", echoFwd, 2*time.Second)
		if err != nil {
			t.Fatalf("dial idle port: %v", err)
		}
		time.Sleep(180 * time.Millisecond)
		_ = c.Close()
	}

	// 3. A hung remote backend while another stream on the same session actively receives
	// remote bytes must NOT falsely blame, suspect-scale, or evict the healthy tunnel session.
	activeEcho, err := net.DialTimeout("tcp", echoFwd, 2*time.Second)
	if err != nil {
		t.Fatalf("dial active echo: %v", err)
	}
	defer activeEcho.Close()
	for i := 0; i < 3; i++ {
		silentConn, err := net.DialTimeout("tcp", silentFwd, 2*time.Second)
		if err != nil {
			t.Fatalf("dial silent backend: %v", err)
		}
		_, _ = silentConn.Write([]byte("wait-forever"))
		// Drive remote progress on the same session while silentConn waits past StallThreshold.
		time.Sleep(80 * time.Millisecond)
		msg := []byte("keep-progress-alive")
		_ = activeEcho.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := activeEcho.Write(msg); err != nil {
			t.Fatalf("active echo write: %v", err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(activeEcho, got); err != nil {
			t.Fatalf("active echo read: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
		// Issuing a new stream while silentConn is still open past StallThreshold must not
		// treat the healthy session as suspect or trigger unnecessary pool expansion.
		echoRoundTrip(t, echoFwd, []byte("concurrent-while-silent-open"))
		_ = silentConn.Close()
	}

	// Give any deferred handlers time to settle, then verify session #0 was never evicted or scaled.
	time.Sleep(150 * time.Millisecond)
	if proxy.TunnelClosed(0) || proxy.TotalTunnels() != 1 {
		t.Fatalf("healthy session was falsely evicted or expanded (closed=%v, totalTunnels=%d)", proxy.TunnelClosed(0), proxy.TotalTunnels())
	}
	echoRoundTrip(t, echoFwd, []byte("still-on-original-session"))
}

// greyFailProxy simulates a local TLS/SNI proxy (like nginx) fronting a path
// experiencing WAN grey failure: /channel control traffic and fresh /tunnel
// HTTP 101 + ready-byte handshakes always succeed, while /tunnel smux data
// traffic stalls whenever greyFailed is true.
type greyFailProxy struct {
	addr       string
	ln         net.Listener
	targetAddr string
	greyFailed atomic.Bool
	tunnelHits atomic.Int64
}

func newGreyFailProxy(t *testing.T, targetAddr string) *greyFailProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen greyFailProxy: %v", err)
	}
	p := &greyFailProxy{
		addr:       ln.Addr().String(),
		ln:         ln,
		targetAddr: targetAddr,
	}
	t.Cleanup(func() { _ = ln.Close() })
	go p.serve()
	return p
}

func (p *greyFailProxy) SetGreyFailed(v bool) {
	p.greyFailed.Store(v)
}

func (p *greyFailProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handleConn(c)
	}
}

func (p *greyFailProxy) handleConn(src net.Conn) {
	defer src.Close()
	dst, err := net.DialTimeout("tcp", p.targetAddr, 2*time.Second)
	if err != nil {
		return
	}
	defer dst.Close()

	// Peek the HTTP request line + headers to distinguish /channel from /tunnel.
	br := bufio.NewReader(src)
	var reqBuf bytes.Buffer
	isTunnel := false
	for i := 0; i < 64; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if i == 0 && strings.Contains(line, " /tunnel") {
			isTunnel = true
		}
		reqBuf.WriteString(line)
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if _, err := dst.Write(reqBuf.Bytes()); err != nil {
		return
	}

	if !isTunnel {
		// /channel always passes freely (reproducing small heartbeats succeeding during grey failure).
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(dst, br)
			_ = dst.Close()
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(src, dst)
			_ = src.Close()
		}()
		wg.Wait()
		return
	}

	p.tunnelHits.Add(1)

	// Relay HTTP 101 response from server to client.
	dstBr := bufio.NewReader(dst)
	var respBuf bytes.Buffer
	for i := 0; i < 64; i++ {
		line, err := dstBr.ReadString('\n')
		if err != nil {
			return
		}
		respBuf.WriteString(line)
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if _, err := src.Write(respBuf.Bytes()); err != nil {
		return
	}

	// Relay the 1-byte TunnelReadyByte so fresh /tunnel sessions always finish handshake
	// and register as "healthy" on the server (the exact fresh-session honeymoon trap).
	var ready [1]byte
	if _, err := io.ReadFull(br, ready[:]); err != nil {
		return
	}
	if _, err := dst.Write(ready[:]); err != nil {
		return
	}

	// Copy smux data; when greyFailed is true, silently blackhole data frames while
	// keeping both TCP sides open (simulating nginx holding loopback open during WAN stalls).
	copyWithGreyFail := func(w net.Conn, r io.Reader) {
		buf := make([]byte, 16*1024)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				if p.greyFailed.Load() {
					continue
				}
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyWithGreyFail(dst, br)
		_ = dst.Close()
	}()
	go func() {
		defer wg.Done()
		copyWithGreyFail(src, dstBr)
		_ = src.Close()
	}()
	wg.Wait()
}

func TestWSMuxGreyFailurePriorityFailoverAndSyntheticProbeRecovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:               "127.0.0.1:0",
		Token:                  "grey-fail-token",
		Ports:                  []string{"127.0.0.1:0=" + echoAddr},
		Nodelay:                true,
		KeepAlive:              10 * time.Second,
		Heartbeat:              200 * time.Millisecond,
		HeartbeatTimeout:       2 * time.Second,
		Spillover:              false, // Critical: spillover disabled, yet grey-failure MUST fail over!
		ScaleCooldown:          50 * time.Millisecond,
		DecayInterval:          200 * time.Millisecond,
		MuxCon:                 8,
		MuxVersion:             2,
		Mode:                   config.WSMUX,
		StallThreshold:         120 * time.Millisecond,
		StallCooldown:          150 * time.Millisecond,
		MaxStallsBeforeEvict:   2,
		HealthProbeInterval:    100 * time.Millisecond,
		PathEvictionWindow:     30 * time.Second,
		CircuitBaseBackoff:     350 * time.Millisecond,
		CircuitMaxBackoff:      1400 * time.Millisecond,
		CircuitStabilityWindow: 2 * time.Second,
		ProbeInterval:          80 * time.Millisecond,
		ProbeTimeout:           400 * time.Millisecond,
		ProbePayloadBytes:      16 * 1024,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	greyProxy := newGreyFailProxy(t, srv.TunnelAddr())

	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:             "grey-fail-token",
		Nodelay:           true,
		KeepAlive:         10 * time.Second,
		RetryInterval:     100 * time.Millisecond,
		DialTimeOut:       2 * time.Second,
		ReplenishInterval: 100 * time.Millisecond,
		MuxVersion:        2,
		Mode:              config.WSMUX,
		Paths: []config.ClientPathConfig{
			{
				Name:           "mlv-ip1",
				RemoteAddr:     greyProxy.addr,
				Priority:       1,
				Weight:         1,
				ConnectionPool: 3,
				MaxPool:        6,
			},
			{
				Name:           "mlv-ip2",
				RemoteAddr:     srv.TunnelAddr(),
				Priority:       2,
				Weight:         1,
				ConnectionPool: 1,
				MaxPool:        6,
			},
		},
	}, quietLogger())
	clnt.Start()

	waitFor(t, 5*time.Second, "both paths up on tier 1", func() bool {
		rep := srv.PathStatus()
		p1, ok1 := findPath(rep, "mlv-ip1")
		p2, ok2 := findPath(rep, "mlv-ip2")
		return ok1 && ok2 && p1.Up && p1.ActiveSessions == 3 && p2.Up && p2.ActiveSessions == 1 && rep.ActivePriorityTier == 1
	})

	forwardAddr := srv.LocalAddrs()[0]

	// Phase 1: Healthy primary serves traffic; standby carries 0 streams.
	for i := 0; i < 4; i++ {
		echoRoundTrip(t, forwardAddr, []byte(fmt.Sprintf("healthy-%d", i)))
	}
	if p2, _ := findPath(srv.PathStatus(), "mlv-ip2"); p2.TotalStreams != 0 {
		t.Fatalf("expected standby mlv-ip2 to carry 0 streams while primary is healthy, got %d", p2.TotalStreams)
	}

	// Phase 2: Primary enters grey failure (/channel and fresh /tunnel handshakes still succeed, data stalls).
	greyProxy.SetGreyFailed(true)

	// Drive sequential requests until primary's circuit trips open and tier 2 takes over cleanly.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		_ = tryEchoRoundTrip(forwardAddr, []byte("probe-during-grey-fail"), 220*time.Millisecond)
		rep := srv.PathStatus()
		p1, _ := findPath(rep, "mlv-ip1")
		if rep.ActivePriorityTier == 2 && p1.CircuitState != "healthy" {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}

	rep := srv.PathStatus()
	p1, _ := findPath(rep, "mlv-ip1")
	if rep.ActivePriorityTier != 2 || p1.CircuitState == "healthy" || !p1.ControlUp {
		t.Fatalf("expected failover to tier 2 with mlv-ip1 demoted while controlUp=true, got tier=%d p1=%+v", rep.ActivePriorityTier, p1)
	}
	if p1.ActiveSessions > 6 {
		t.Fatalf("server session cap violated on grey-failed mlv-ip1: active=%d > max_pool=6", p1.ActiveSessions)
	}

	// All user traffic now flows 100% cleanly on standby mlv-ip2 while synthetic probes fail in background.
	for i := 0; i < 6; i++ {
		if err := tryEchoRoundTrip(forwardAddr, []byte(fmt.Sprintf("standby-%d", i)), 1*time.Second); err != nil {
			t.Fatalf("expected 100%% success on tier 2 during primary grey failure (iter %d): %v", i, err)
		}
	}
	waitFor(t, 4*time.Second, "at least one synthetic probe fails while primary stays grey-failed", func() bool {
		p1, _ := findPath(srv.PathStatus(), "mlv-ip1")
		return p1.ProbeFailures >= 1 && p1.CircuitState != "healthy"
	})

	// Phase 3: Primary recovers -> synthetic data probe heals mlv-ip1 without sacrificing user traffic,
	// and traffic automatically fails back to priority tier 1.
	greyProxy.SetGreyFailed(false)

	waitFor(t, 6*time.Second, "synthetic probe promotes mlv-ip1 back to healthy tier 1", func() bool {
		rep := srv.PathStatus()
		p1, ok := findPath(rep, "mlv-ip1")
		return ok && rep.ActivePriorityTier == 1 && p1.CircuitState == "healthy" && p1.State == "up"
	})

	p1Before, _ := findPath(srv.PathStatus(), "mlv-ip1")
	for i := 0; i < 4; i++ {
		echoRoundTrip(t, forwardAddr, []byte(fmt.Sprintf("recovered-%d", i)))
	}
	p1After, _ := findPath(srv.PathStatus(), "mlv-ip1")
	if p1After.TotalStreams <= p1Before.TotalStreams {
		t.Fatalf("expected traffic to fail back to mlv-ip1 after synthetic probe recovery (before=%d after=%d)",
			p1Before.TotalStreams, p1After.TotalStreams)
	}
}

func TestWSMuxClientTCPInfoFailoverAndZombieEvictionBehindProxy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:               "127.0.0.1:0",
		Token:                  "client-tcp-token",
		Ports:                  []string{"127.0.0.1:0=" + echoAddr},
		Nodelay:                true,
		KeepAlive:              10 * time.Second,
		Heartbeat:              200 * time.Millisecond,
		HeartbeatTimeout:       2 * time.Second,
		Spillover:              false,
		ScaleCooldown:          50 * time.Millisecond,
		MuxCon:                 8,
		MuxVersion:             2,
		Mode:                   config.WSMUX,
		HealthProbeInterval:    100 * time.Millisecond,
		PathEvictionWindow:     30 * time.Second,
		CircuitBaseBackoff:     350 * time.Millisecond,
		CircuitMaxBackoff:      1200 * time.Millisecond,
		CircuitStabilityWindow: 2 * time.Second,
		ProbeInterval:          80 * time.Millisecond,
		ProbeTimeout:           500 * time.Millisecond,
		ProbePayloadBytes:      16 * 1024,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	greyProxy := newGreyFailProxy(t, srv.TunnelAddr())

	var primarySevere atomic.Bool
	clientTCPProbe := func(raw net.Conn) network.TCPHealthInfo {
		if raw != nil && raw.RemoteAddr() != nil && raw.RemoteAddr().String() == greyProxy.addr {
			if primarySevere.Load() {
				return network.TCPHealthInfo{
					Supported: true, Established: true, Loopback: false,
					RTO: 6 * time.Second, RTT: 1500 * time.Millisecond,
					SndCwnd: 1, Unacked: 3, Retrans: 2, TotalRetrans: 25, Lost: 2, Backoff: 3,
				}
			}
			return network.TCPHealthInfo{
				Supported: true, Established: true, Loopback: false,
				RTO: 240 * time.Millisecond, RTT: 40 * time.Millisecond, SndCwnd: 20,
			}
		}
		return network.TCPHealthInfo{
			Supported: true, Established: true, Loopback: false,
			RTO: 240 * time.Millisecond, RTT: 40 * time.Millisecond, SndCwnd: 20,
		}
	}

	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:               "client-tcp-token",
		Nodelay:             true,
		KeepAlive:           10 * time.Second,
		RetryInterval:       100 * time.Millisecond,
		DialTimeOut:         2 * time.Second,
		ReplenishInterval:   80 * time.Millisecond,
		HealthProbeInterval: 80 * time.Millisecond,
		EvictWindow:         30 * time.Second,
		EvictBackoffBase:    250 * time.Millisecond,
		EvictBackoffMax:     1000 * time.Millisecond,
		TCPProbe:            clientTCPProbe,
		MuxVersion:          2,
		Mode:                config.WSMUX,
		Paths: []config.ClientPathConfig{
			{
				Name:           "mlv-ip1",
				RemoteAddr:     greyProxy.addr,
				Priority:       1,
				Weight:         1,
				ConnectionPool: 4,
				MaxPool:        8,
			},
			{
				Name:           "mlv-ip2",
				RemoteAddr:     srv.TunnelAddr(),
				Priority:       2,
				Weight:         1,
				ConnectionPool: 1,
				MaxPool:        8,
			},
		},
	}, quietLogger())
	clnt.Start()

	waitFor(t, 5*time.Second, "mlv-ip1 (4 sessions) and mlv-ip2 (1 session) up", func() bool {
		rep := srv.PathStatus()
		p1, ok1 := findPath(rep, "mlv-ip1")
		p2, ok2 := findPath(rep, "mlv-ip2")
		return ok1 && ok2 && p1.ActiveSessions == 4 && p2.ActiveSessions == 1 && rep.ActivePriorityTier == 1
	})

	// Trigger WAN TCP_INFO collapse on client side ONLY (while proxy stays open and ZERO user streams are sent!).
	greyProxy.SetGreyFailed(true)
	primarySevere.Store(true)

	waitFor(t, 4*time.Second, "client TCP_INFO immediately fails over server to tier 2 and clears zombies", func() bool {
		rep := srv.PathStatus()
		p1, ok := findPath(rep, "mlv-ip1")
		return ok && rep.ActivePriorityTier == 2 && p1.CircuitState != "healthy" && p1.ClientHasHealth && p1.ClientThrottled && p1.ActiveSessions <= 1
	})

	// Zero-stall user experience: every single request succeeds on the very first attempt via mlv-ip2!
	forwardAddr := srv.LocalAddrs()[0]
	for i := 0; i < 6; i++ {
		if err := tryEchoRoundTrip(forwardAddr, []byte(fmt.Sprintf("zero-stall-%d", i)), 1*time.Second); err != nil {
			t.Fatalf("user request %d failed despite proactive client TCP_INFO failover: %v", i, err)
		}
	}

	// Recover primary WAN TCP_INFO and data plane -> synthetic probe heals mlv-ip1 and client restores full pool (4).
	primarySevere.Store(false)
	greyProxy.SetGreyFailed(false)

	waitFor(t, 6*time.Second, "synthetic probe heals primary and client restores full pool of 4 sessions", func() bool {
		rep := srv.PathStatus()
		p1, ok := findPath(rep, "mlv-ip1")
		return ok && rep.ActivePriorityTier == 1 && p1.CircuitState == "healthy" && p1.ActiveSessions == 4
	})
}

func TestWSMuxDemotedSinglePathRecoversUnderSustainedLongLivedStreams(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	echoAddr := startEchoServer(t, ctx)

	srv := servertransport.NewWSMuxServer(ctx, &servertransport.WsMuxConfig{
		BindAddr:               "127.0.0.1:0",
		Token:                  "solo-recover-token",
		Ports:                  []string{"127.0.0.1:0=" + echoAddr},
		Nodelay:                true,
		KeepAlive:              10 * time.Second,
		Heartbeat:              200 * time.Millisecond,
		HeartbeatTimeout:       2 * time.Second,
		Spillover:              false,
		ScaleCooldown:          50 * time.Millisecond,
		MuxCon:                 1,
		MuxVersion:             2,
		Mode:                   config.WSMUX,
		HealthProbeInterval:    80 * time.Millisecond,
		PathEvictionWindow:     30 * time.Second,
		CircuitBaseBackoff:     250 * time.Millisecond,
		CircuitMaxBackoff:      1000 * time.Millisecond,
		CircuitStabilityWindow: 2 * time.Second,
		ProbeInterval:          60 * time.Millisecond,
		ProbeTimeout:           600 * time.Millisecond,
		ProbePayloadBytes:      16 * 1024,
	}, quietLogger())
	if err := srv.StartWithError(); err != nil {
		t.Fatalf("server StartWithError: %v", err)
	}
	<-srv.Ready()

	var degraded atomic.Bool
	clientTCPProbe := func(raw net.Conn) network.TCPHealthInfo {
		if degraded.Load() {
			return network.TCPHealthInfo{
				Supported: true, Established: true, Loopback: false,
				RTO: 3500 * time.Millisecond, RTT: 900 * time.Millisecond, SndCwnd: 2, Unacked: 1, Backoff: 1,
			}
		}
		return network.TCPHealthInfo{
			Supported: true, Established: true, Loopback: false,
			RTO: 240 * time.Millisecond, RTT: 40 * time.Millisecond, SndCwnd: 20,
		}
	}

	clnt := clienttransport.NewWSMuxClient(ctx, &clienttransport.WsMuxConfig{
		Token:               "solo-recover-token",
		Nodelay:             true,
		KeepAlive:           10 * time.Second,
		RetryInterval:       100 * time.Millisecond,
		DialTimeOut:         2 * time.Second,
		ReplenishInterval:   80 * time.Millisecond,
		HealthProbeInterval: 80 * time.Millisecond,
		TCPProbe:            clientTCPProbe,
		MuxVersion:          2,
		Mode:                config.WSMUX,
		Paths: []config.ClientPathConfig{
			{
				Name:           "solo",
				RemoteAddr:     srv.TunnelAddr(),
				Priority:       1,
				Weight:         1,
				ConnectionPool: 2,
				MaxPool:        4,
			},
		},
	}, quietLogger())
	clnt.Start()

	waitFor(t, 5*time.Second, "solo path up with 2 sessions", func() bool {
		p, ok := findPath(srv.PathStatus(), "solo")
		return ok && p.ActiveSessions == 2 && p.CircuitState == "healthy"
	})

	forwardAddr := srv.LocalAddrs()[0]

	// Hold 2 long-lived active streams occupying BOTH sessions (mux_con=1, connection_pool=2).
	var held []net.Conn
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		c, err := net.DialTimeout("tcp", forwardAddr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial held stream %d: %v", i, err)
		}
		msg := []byte(fmt.Sprintf("hold-%d", i))
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("write held stream %d: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("read held stream %d: %v", i, err)
		}
		_ = c.SetDeadline(time.Time{})
		held = append(held, c)
	}

	// Demote path while both sessions carry live streams (TCPHealthDegraded spares existing pool).
	degraded.Store(true)
	waitFor(t, 4*time.Second, "solo circuit opens while 2 long-lived streams remain active", func() bool {
		p, ok := findPath(srv.PathStatus(), "solo")
		return ok && p.CircuitState != "healthy" && p.ActiveStreams == 2
	})

	// Recover WAN TCP health while both long-lived streams stay open -> server must request a 3rd
	// dedicated idle probe socket (bounded by max_pool=4), probe it cleanly, and promote solo back
	// to healthy WITHOUT dropping either long-lived stream!
	degraded.Store(false)
	waitFor(t, 6*time.Second, "solo recovers via dedicated 3rd probe socket despite 2 busy sessions", func() bool {
		p, ok := findPath(srv.PathStatus(), "solo")
		return ok && p.CircuitState == "healthy" && p.ProbesSucceeded >= 1
	})

	// Both original long-lived streams MUST still be alive and forwarding cleanly!
	for i, c := range held {
		msg := []byte(fmt.Sprintf("still-alive-%d", i))
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("held stream %d write failed after probe recovery: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatalf("held stream %d read failed after probe recovery: %v", i, err)
		}
	}
	// A 3rd concurrent connection must now succeed immediately.
	echoRoundTrip(t, forwardAddr, []byte("third-stream-after-recovery"))
}
