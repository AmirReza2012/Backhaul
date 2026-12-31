//go:build linux

package network

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// ProbeTCPHealth queries Linux TCP_INFO on rawConn (unwrapping TLS/wrapper layers
// to the underlying *net.TCPConn). Returns Supported=false if rawConn is not a
// live TCP socket or the getsockopt call fails.
func ProbeTCPHealth(rawConn net.Conn) TCPHealthInfo {
	tc := UnwrapTCPConn(rawConn)
	if tc == nil {
		return TCPHealthInfo{}
	}
	sc, err := tc.SyscallConn()
	if err != nil {
		return TCPHealthInfo{}
	}

	var (
		info  *unix.TCPInfo
		soErr error
	)
	if err := sc.Control(func(fd uintptr) {
		info, soErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || soErr != nil || info == nil {
		return TCPHealthInfo{}
	}

	// Linux UAPI TCP_ESTABLISHED (netinet/tcp.h / net/tcp_states.h).
	const linuxTCPEstablished = 1

	return TCPHealthInfo{
		Supported:    true,
		Established:  info.State == linuxTCPEstablished,
		Loopback:     isLoopbackRemoteAddr(tc.RemoteAddr()),
		RTO:          time.Duration(info.Rto) * time.Microsecond,
		RTT:          time.Duration(info.Rtt) * time.Microsecond,
		SndCwnd:      info.Snd_cwnd,
		Unacked:      info.Unacked,
		Retrans:      info.Retrans,
		TotalRetrans: info.Total_retrans,
		Lost:         info.Lost,
		Backoff:      info.Backoff,
		Retransmits:  info.Retransmits,
	}
}
