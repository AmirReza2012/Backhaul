package network

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"time"
)

// UdpDialer establishes a connected UDP socket to remoteAddress, optionally
// binding outbound traffic to bindIface (an IP literal or interface name).
func UdpDialer(ctx context.Context, remoteAddress string, bindIface string, timeout time.Duration) (*net.UDPConn, error) {
	conn, err := dialContextWithBinding(ctx, "udp", remoteAddress, bindIface, timeout, func(localAddr net.Addr, bindControl func(network, address string, c syscall.RawConn) error) *net.Dialer {
		return &net.Dialer{
			Timeout:   timeout,
			LocalAddr: localAddr,
			Control:   bindControl,
		}
	})
	if err != nil {
		return nil, err
	}

	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("failed to convert net.Conn to *net.UDPConn")
	}

	return udpConn, nil
}
