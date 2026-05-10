package network

import (
	"fmt"
	"net"
)

// ResolveBindAddr resolves an interface name (e.g. "eth0") or a bare IP address
// to the "ip:0" format expected by TcpDialer's localSrc parameter.
// Returns "" when iface is empty, meaning the OS will pick the outbound interface.
func ResolveBindAddr(iface string) (string, error) {
	if iface == "" {
		return "", nil
	}

	if ip := net.ParseIP(iface); ip != nil {
		return ip.String() + ":0", nil
	}

	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return "", fmt.Errorf("interface %q not found: %w", iface, err)
	}

	addrs, err := ifi.Addrs()
	if err != nil {
		return "", fmt.Errorf("cannot list addresses for interface %q: %w", iface, err)
	}

	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String() + ":0", nil
		}
	}

	return "", fmt.Errorf("no usable IPv4 address on interface %q", iface)
}
