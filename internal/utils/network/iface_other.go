//go:build !linux

package network

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

func prepareDeviceBinding(netw string, remoteIP net.IP, device string) (net.Addr, func(network, address string, c syscall.RawConn) error, error) {
	if device == "" {
		return nil, nil, nil
	}

	ifi, err := net.InterfaceByName(device)
	if err != nil {
		return nil, nil, fmt.Errorf("interface %q not found: %w", device, err)
	}
	if ifi.Flags&net.FlagUp == 0 {
		return nil, nil, fmt.Errorf("interface %q is down", device)
	}

	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, nil, fmt.Errorf("cannot list addresses for interface %q: %w", device, err)
	}

	addrStr, err := selectInterfaceBindAddr(ifi.Name, ifi.Flags, addrs, remoteIP)
	if err != nil {
		return nil, nil, err
	}

	localAddr, err := resolveLocalAddr(netw, addrStr)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to resolve interface %q bind address %q: %w", device, addrStr, err)
	}

	return localAddr, nil, nil
}

type dialCandidate struct {
	ipNetwork    string
	localAddr    net.Addr
	remoteTarget string
}

func dialDeviceContext(
	ctx context.Context,
	baseNetwork string,
	remoteAddress string,
	device string,
	timeout time.Duration,
	buildDialer func(localAddr net.Addr, bindControl func(network, address string, c syscall.RawConn) error) *net.Dialer,
) (net.Conn, error) {
	if device == "" {
		return buildDialer(nil, nil).DialContext(ctx, baseNetwork, remoteAddress)
	}

	ifi, err := net.InterfaceByName(device)
	if err != nil {
		return nil, fmt.Errorf("interface %q not found: %w", device, err)
	}
	if ifi.Flags&net.FlagUp == 0 {
		return nil, fmt.Errorf("interface %q is down", device)
	}

	addrs, err := ifi.Addrs()
	if err != nil {
		return nil, fmt.Errorf("cannot list addresses for interface %q: %w", device, err)
	}

	host, port, err := net.SplitHostPort(remoteAddress)
	if err != nil {
		return nil, fmt.Errorf("invalid remote address %q: %w", remoteAddress, err)
	}

	dialCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	var ips []net.IPAddr
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Is4In6() && addr.Zone() == "" {
			addr = addr.Unmap()
		}
		ips = []net.IPAddr{{IP: net.IP(addr.AsSlice()), Zone: addr.Zone()}}
	} else {
		ips, err = net.DefaultResolver.LookupIPAddr(dialCtx, host)
		if err != nil {
			return nil, fmt.Errorf("DNS resolution: %w", err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("DNS resolution: no addresses found for %q", host)
		}
	}

	var candidates []dialCandidate
	var lastErr error
	for _, ipAddr := range ips {
		ipNetwork := baseNetwork
		if baseNetwork == "tcp" || baseNetwork == "udp" {
			if ipAddr.IP.To4() != nil {
				ipNetwork = baseNetwork + "4"
			} else {
				ipNetwork = baseNetwork + "6"
			}
		}

		addrStr, err := selectInterfaceBindAddr(ifi.Name, ifi.Flags, addrs, ipAddr.IP)
		if err != nil {
			lastErr = err
			continue
		}

		localAddr, err := resolveLocalAddr(ipNetwork, addrStr)
		if err != nil {
			lastErr = fmt.Errorf("failed to resolve interface %q bind address %q: %w", device, addrStr, err)
			continue
		}

		candidates = append(candidates, dialCandidate{
			ipNetwork:    ipNetwork,
			localAddr:    localAddr,
			remoteTarget: net.JoinHostPort(ipAddr.String(), port),
		})
	}

	for i, cand := range candidates {
		attemptCtx := dialCtx
		var attemptCancel context.CancelFunc
		if deadline, ok := dialCtx.Deadline(); ok && len(candidates)-i > 1 {
			attemptDeadline := partialDeadline(time.Now(), deadline, len(candidates)-i)
			attemptCtx, attemptCancel = context.WithDeadline(dialCtx, attemptDeadline)
		}

		conn, err := buildDialer(cand.localAddr, nil).DialContext(attemptCtx, cand.ipNetwork, cand.remoteTarget)
		if attemptCancel != nil {
			attemptCancel()
		}
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if dialCtx.Err() != nil {
			break
		}
	}

	return nil, lastErr
}
