package network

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
	"testing"
	"time"
)

func TestClassifyTCPHealth(t *testing.T) {
	tests := []struct {
		name string
		info TCPHealthInfo
		want TCPHealthLevel
	}{
		{
			name: "unsupported platform is healthy",
			info: TCPHealthInfo{Supported: false},
			want: TCPHealthHealthy,
		},
		{
			name: "non-established socket is severe",
			info: TCPHealthInfo{Supported: true, Established: false},
			want: TCPHealthSevere,
		},
		{
			name: "non-established loopback socket is still severe",
			info: TCPHealthInfo{Supported: true, Established: false, Loopback: true},
			want: TCPHealthSevere,
		},
		{
			name: "established loopback socket skips WAN heuristics",
			info: TCPHealthInfo{Supported: true, Established: true, Loopback: true, RTO: 5 * time.Second, SndCwnd: 2, Unacked: 2, Backoff: 3},
			want: TCPHealthHealthy,
		},
		{
			name: "normal idle socket",
			info: TCPHealthInfo{Supported: true, Established: true, RTO: 200 * time.Millisecond, RTT: 40 * time.Millisecond, SndCwnd: 10},
			want: TCPHealthHealthy,
		},
		{
			name: "healthy high-latency WAN link",
			info: TCPHealthInfo{Supported: true, Established: true, RTO: 3 * time.Second, RTT: 900 * time.Millisecond, SndCwnd: 10, Unacked: 4, TotalRetrans: 12},
			want: TCPHealthHealthy,
		},
		{
			name: "active single RTO backoff is degraded",
			info: TCPHealthInfo{Supported: true, Established: true, RTO: 1200 * time.Millisecond, SndCwnd: 10, Unacked: 2, Backoff: 1},
			want: TCPHealthDegraded,
		},
		{
			name: "high RTO with active retransmissions is degraded",
			info: TCPHealthInfo{Supported: true, Established: true, RTO: 2800 * time.Millisecond, SndCwnd: 8, Unacked: 2, Retrans: 1, TotalRetrans: 7},
			want: TCPHealthDegraded,
		},
		{
			name: "idle shaped flow with collapsed cwnd and multi-second RTO is degraded",
			info: TCPHealthInfo{Supported: true, Established: true, RTO: 3200 * time.Millisecond, RTT: 1400 * time.Millisecond, SndCwnd: 2, Unacked: 0, TotalRetrans: 40},
			want: TCPHealthDegraded,
		},
		{
			name: "deep RTO backoff is severe",
			info: TCPHealthInfo{Supported: true, Established: true, RTO: 6 * time.Second, SndCwnd: 2, Unacked: 1, Backoff: 3},
			want: TCPHealthSevere,
		},
		{
			name: "consecutive RTO retransmits is severe",
			info: TCPHealthInfo{Supported: true, Established: true, RTO: 4 * time.Second, SndCwnd: 4, Unacked: 1, Retransmits: 3},
			want: TCPHealthSevere,
		},
		{
			name: "high RTO collapsed cwnd with active loss is severe",
			info: TCPHealthInfo{Supported: true, Established: true, RTO: 4500 * time.Millisecond, SndCwnd: 3, Unacked: 2, Lost: 1},
			want: TCPHealthSevere,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyTCPHealth(tc.info); got != tc.want {
				t.Fatalf("ClassifyTCPHealth(%+v) = %v, want %v", tc.info, got, tc.want)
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

	rawInfo := ProbeTCPHealth(serverConn)
	if !rawInfo.Supported || !rawInfo.Established {
		t.Fatalf("expected supported established TCP_INFO on raw *net.TCPConn, got %+v", rawInfo)
	}
	if !rawInfo.Loopback {
		t.Fatalf("expected Loopback=true on 127.0.0.1 TCP socket, got %+v", rawInfo)
	}
	if rawInfo.SndCwnd == 0 {
		t.Fatalf("expected non-zero SndCwnd on live loopback socket, got %+v", rawInfo)
	}
	if level := ClassifyTCPHealth(rawInfo); level != TCPHealthHealthy {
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

	tlsInfo := ProbeTCPHealth(tlsServer)
	if !tlsInfo.Supported || !tlsInfo.Established || !tlsInfo.Loopback {
		t.Fatalf("expected supported established loopback TCP_INFO through *tls.Conn, got %+v", tlsInfo)
	}
	if level := ClassifyTCPHealth(tlsInfo); level != TCPHealthHealthy {
		t.Fatalf("expected loopback TLS socket to classify healthy, got %v (%+v)", level, tlsInfo)
	}
}
