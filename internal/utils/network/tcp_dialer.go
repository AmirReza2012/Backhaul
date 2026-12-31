package network

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"time"
)

func TcpDialer(ctx context.Context, remoteAddress string, bindIface string, timeout time.Duration, keepAlive time.Duration, nodelay bool, retry int, SO_RCVBUF int, SO_SNDBUF, mss int) (*net.TCPConn, error) {
	var tcpConn *net.TCPConn
	var err error

	retries := retry           // Number of retries
	backoff := 1 * time.Second // Initial backoff duration

	for i := 0; i < retries; i++ {
		// Attempt to establish a TCP connection
		tcpConn, err = attemptTcpDialer(ctx, remoteAddress, bindIface, timeout, keepAlive, nodelay, SO_RCVBUF, SO_SNDBUF, mss)
		if err == nil {
			// Connection successful
			return tcpConn, nil
		}

		// If this is the last retry, return the error
		if i == retries-1 {
			break
		}

		// Wait before retrying unless cancelled
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		backoff *= 2 // Exponential backoff (double the wait time after each failure)
	}

	return nil, err
}

func attemptTcpDialer(
	ctx context.Context,
	remoteAddress string,
	bindIface string,
	timeout time.Duration,
	keepAlive time.Duration,
	nodelay bool,
	SO_RCVBUF int,
	SO_SNDBUF int,
	mss int,
) (*net.TCPConn, error) {

	dialNetwork := dialNetworkForBind("tcp", ParseBindTarget(bindIface))

	// Resolve the address to a TCP address
	tcpAddr, err := net.ResolveTCPAddr(dialNetwork, remoteAddress)
	if err != nil {
		return nil, fmt.Errorf("DNS resolution: %w", err)
	}

	localAddr, bindControl, err := PrepareDialBinding(dialNetwork, tcpAddr.IP, bindIface)
	if err != nil {
		return nil, err
	}

	// Options
	dialer := &net.Dialer{
		Control: func(network, address string, s syscall.RawConn) error {
			if err := ReusePortControl(network, address, s); err != nil {
				return err
			}

			if bindControl != nil {
				if err := bindControl(network, address, s); err != nil {
					return err
				}
			}

			if SO_RCVBUF > 0 || SO_SNDBUF > 0 || mss > 0 {
				var sockErr error
				if err := s.Control(func(fd uintptr) {
					if SO_RCVBUF > 0 {
						if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, SO_RCVBUF); err != nil {
							sockErr = fmt.Errorf("failed to set SO_RCVBUF: %w", err)
							return
						}
					}

					if SO_SNDBUF > 0 {
						if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, SO_SNDBUF); err != nil {
							sockErr = fmt.Errorf("failed to set SO_SNDBUF: %w", err)
							return
						}
					}

					// Set MSS (Maximum Segment Size)
					if mss > 0 {
						if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, mss); err != nil {
							sockErr = fmt.Errorf("failed to set MSS: %w", err)
							return
						}
					}
				}); err != nil {
					return err
				}
				if sockErr != nil {
					return sockErr
				}
			}

			return nil
		},
		Timeout:         timeout, // Set the connection timeout
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Interval: keepAlive, Count: 9, Idle: 0},
		LocalAddr:       localAddr,
	}

	// Dial the TCP connection with a timeout
	conn, err := dialer.DialContext(ctx, dialNetwork, tcpAddr.String())
	if err != nil {
		return nil, err
	}

	// Type assert the net.Conn to *net.TCPConn
	tcpConn, ok := conn.(*net.TCPConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("failed to convert net.Conn to *net.TCPConn")
	}

	if !nodelay {
		err = tcpConn.SetNoDelay(false)
		if err != nil {
			tcpConn.Close()
			return nil, fmt.Errorf("failed to set TCP_NODELAY to %v: %w", nodelay, err)
		}
	}

	return tcpConn, nil
}
