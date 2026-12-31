package transport

import (
	"net"
	"time"
)

type tcpHealthLevel int

const (
	tcpHealthHealthy tcpHealthLevel = iota
	tcpHealthDegraded
	tcpHealthSevere
)

// tcpHealthInfo captures a platform-neutral subset of kernel TCP socket state
// (populated from Linux TCP_INFO via GetsockoptTCPInfo; Supported=false elsewhere).
type tcpHealthInfo struct {
	Supported   bool
	Established bool
	RTO         time.Duration
	RTT         time.Duration
	SndCwnd     uint32
	Unacked     uint32
	Retrans     uint32
	Lost        uint32
	Backoff     uint8
	Retransmits uint8
}

// unwrapTCPConn peels wrapper layers (such as *tls.Conn in wssmux) that expose
// NetConn() net.Conn until the underlying *net.TCPConn is reached.
func unwrapTCPConn(c net.Conn) *net.TCPConn {
	type netConnProvider interface {
		NetConn() net.Conn
	}
	for i := 0; i < 8 && c != nil; i++ {
		if tc, ok := c.(*net.TCPConn); ok {
			return tc
		}
		p, ok := c.(netConnProvider)
		if !ok {
			return nil
		}
		next := p.NetConn()
		if next == c {
			return nil
		}
		c = next
	}
	return nil
}

// classifyTCPHealth maps a kernel TCP socket snapshot to a health level.
// Thresholds are conservative so normal high-latency WAN links remain healthy
// while sockets wedged in RTO backoff or collapsed cwnd are flagged.
func classifyTCPHealth(info tcpHealthInfo) tcpHealthLevel {
	if !info.Supported {
		return tcpHealthHealthy
	}
	if !info.Established {
		return tcpHealthSevere
	}

	if info.Unacked > 0 {
		// Multiple consecutive RTO timeouts on unacknowledged data: socket is wedged.
		if info.Backoff >= 3 || info.Retransmits >= 3 {
			return tcpHealthSevere
		}
		// High RTO + collapsed cwnd + active loss/retransmission while packets are stuck in flight.
		if info.RTO >= 4*time.Second && info.SndCwnd > 0 && info.SndCwnd <= 4 &&
			(info.Retrans > 0 || info.Lost > 0 || info.Backoff >= 1 || info.Retransmits >= 1) {
			return tcpHealthSevere
		}
		// Actively experiencing RTO backoff or high-RTO retransmissions.
		if info.Backoff >= 1 || info.Retransmits >= 1 {
			return tcpHealthDegraded
		}
		if info.RTO >= 2500*time.Millisecond && (info.Retrans > 0 || info.Lost > 0) {
			return tcpHealthDegraded
		}
	}

	// Between requests (Unacked == 0), a per-flow-shaped/wedged TCP flow still
	// exhibits a collapsed congestion window alongside a multi-second RTO.
	if info.RTO >= 2500*time.Millisecond && info.SndCwnd > 0 && info.SndCwnd <= 4 {
		return tcpHealthDegraded
	}

	return tcpHealthHealthy
}
