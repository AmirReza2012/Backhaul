//go:build !linux

package network

import (
	"fmt"
	"net"
	"syscall"
)

func prepareDeviceBinding(netw string, remoteIP net.IP, device string) (net.Addr, func(network, address string, c syscall.RawConn) error, error) {
	if device == "" {
		return nil, nil, nil
	}

	ifi, err := net.InterfaceByName(device)
	if err != nil {
		return nil, nil, fmt.Errorf("interface %q not found: %w", device, err)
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
