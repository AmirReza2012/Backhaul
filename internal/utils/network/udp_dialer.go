package network

import (
	"context"
	"fmt"
	"net"
	"time"
)

// UdpDialer establishes a connected UDP socket to remoteAddress, optionally
// binding outbound traffic to bindIface (an IP literal or interface name).
func UdpDialer(ctx context.Context, remoteAddress string, bindIface string, timeout time.Duration) (*net.UDPConn, error) {
	dialNetwork := dialNetworkForBind("udp", ParseBindTarget(bindIface))

	remoteAddr, err := net.ResolveUDPAddr(dialNetwork, remoteAddress)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve tunnel address: %w", err)
	}

	localAddr, bindControl, err := PrepareDialBinding(dialNetwork, remoteAddr.IP, bindIface)
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{
		Timeout:   timeout,
		LocalAddr: localAddr,
		Control:   bindControl,
	}

	conn, err := dialer.DialContext(ctx, dialNetwork, remoteAddr.String())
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
