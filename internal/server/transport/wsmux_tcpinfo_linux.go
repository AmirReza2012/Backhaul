//go:build linux

package transport

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

func probeTCPHealth(rawConn net.Conn) tcpHealthInfo {
	tc := unwrapTCPConn(rawConn)
	if tc == nil {
		return tcpHealthInfo{}
	}
	sc, err := tc.SyscallConn()
	if err != nil {
		return tcpHealthInfo{}
	}

	var (
		info  *unix.TCPInfo
		soErr error
	)
	if err := sc.Control(func(fd uintptr) {
		info, soErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || soErr != nil || info == nil {
		return tcpHealthInfo{}
	}

	// Linux UAPI TCP_ESTABLISHED (netinet/tcp.h / net/tcp_states.h).
	const linuxTCPEstablished = 1

	return tcpHealthInfo{
		Supported:   true,
		Established: info.State == linuxTCPEstablished,
		RTO:         time.Duration(info.Rto) * time.Microsecond,
		RTT:         time.Duration(info.Rtt) * time.Microsecond,
		SndCwnd:     info.Snd_cwnd,
		Unacked:     info.Unacked,
		Retrans:     info.Retrans,
		Lost:        info.Lost,
		Backoff:     info.Backoff,
		Retransmits: info.Retransmits,
	}
}
