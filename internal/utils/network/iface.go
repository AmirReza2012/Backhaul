package network

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// BindKind classifies a configured client iface value.
type BindKind int

const (
	// BindNone indicates no explicit outbound binding (OS default).
	BindNone BindKind = iota
	// BindIP indicates an IPv4 or IPv6 literal to bind via LocalAddr.
	BindIP
	// BindDevice indicates a network interface/device name (e.g. "mlv-fra", "eth0").
	BindDevice
)

// BindTarget describes how an outbound connection should be bound.
type BindTarget struct {
	Kind      BindKind
	Raw       string
	IP        net.IP
	Zone      string
	LocalAddr string
	Device    string
}

// ParseBindTarget classifies iface as unset (BindNone), an IP literal (BindIP),
// or a network device/interface name (BindDevice).
func ParseBindTarget(iface string) BindTarget {
	trimmed := strings.TrimSpace(iface)
	if trimmed == "" {
		return BindTarget{Kind: BindNone, Raw: iface}
	}

	candidate := trimmed
	if strings.HasPrefix(candidate, "[") && strings.HasSuffix(candidate, "]") {
		candidate = candidate[1 : len(candidate)-1]
	}

	if addr, err := netip.ParseAddr(candidate); err == nil {
		if addr.Is4In6() && addr.Zone() == "" {
			addr = addr.Unmap()
		}
		return BindTarget{
			Kind:      BindIP,
			Raw:       iface,
			IP:        net.IP(addr.AsSlice()),
			Zone:      addr.Zone(),
			LocalAddr: net.JoinHostPort(addr.String(), "0"),
		}
	}

	return BindTarget{
		Kind:   BindDevice,
		Raw:    iface,
		Device: trimmed,
	}
}

// dialNetworkForBind narrows "tcp"/"udp" to "tcp4"/"tcp6" or "udp4"/"udp6"
// when binding to an explicit IP literal so hostname resolution matches the
// local address family.
func dialNetworkForBind(baseNetwork string, target BindTarget) string {
	if target.Kind != BindIP || (baseNetwork != "tcp" && baseNetwork != "udp") {
		return baseNetwork
	}
	if target.IP.To4() != nil {
		return baseNetwork + "4"
	}
	return baseNetwork + "6"
}

// PrepareDialBinding returns the LocalAddr and optional Dialer.Control function
// needed to bind an outbound connection to bindIface (empty, IP literal, or
// device name) for the given network ("tcp"/"udp" family) and optional remoteIP.
func PrepareDialBinding(network string, remoteIP net.IP, bindIface string) (net.Addr, func(network, address string, c syscall.RawConn) error, error) {
	target := ParseBindTarget(bindIface)
	switch target.Kind {
	case BindNone:
		return nil, nil, nil
	case BindIP:
		localAddr, err := resolveLocalAddr(network, target.LocalAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to resolve local bind address %q: %w", target.LocalAddr, err)
		}
		return localAddr, nil, nil
	case BindDevice:
		return prepareDeviceBinding(network, remoteIP, target.Device)
	default:
		return nil, nil, fmt.Errorf("unknown bind target kind: %d", target.Kind)
	}
}

// dialContextWithBinding dials remoteAddress on baseNetwork ("tcp" or "udp")
// while applying bindIface. On Linux (and for BindNone/BindIP on all platforms),
// remoteAddress is passed directly to net.Dialer.DialContext so DNS resolution
// respects ctx/timeout and preserves Happy Eyeballs and multi-IP failover.
func dialContextWithBinding(
	ctx context.Context,
	baseNetwork string,
	remoteAddress string,
	bindIface string,
	timeout time.Duration,
	buildDialer func(localAddr net.Addr, bindControl func(network, address string, c syscall.RawConn) error) *net.Dialer,
) (net.Conn, error) {
	target := ParseBindTarget(bindIface)
	switch target.Kind {
	case BindNone:
		return buildDialer(nil, nil).DialContext(ctx, baseNetwork, remoteAddress)
	case BindIP:
		dialNetwork := dialNetworkForBind(baseNetwork, target)
		localAddr, err := resolveLocalAddr(dialNetwork, target.LocalAddr)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve local bind address %q: %w", target.LocalAddr, err)
		}
		return buildDialer(localAddr, nil).DialContext(ctx, dialNetwork, remoteAddress)
	case BindDevice:
		return dialDeviceContext(ctx, baseNetwork, remoteAddress, target.Device, timeout, buildDialer)
	default:
		return nil, fmt.Errorf("unknown bind target kind: %d", target.Kind)
	}
}

func resolveLocalAddr(network, addr string) (net.Addr, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
		tcpAddr, err := net.ResolveTCPAddr(network, addr)
		if err != nil {
			return nil, err
		}
		return tcpAddr, nil
	case "udp", "udp4", "udp6":
		udpAddr, err := net.ResolveUDPAddr(network, addr)
		if err != nil {
			return nil, err
		}
		return udpAddr, nil
	default:
		return nil, fmt.Errorf("unsupported network %q for local bind", network)
	}
}

// partialDeadline divides the remaining time before deadline across
// addrsRemaining dial candidates so a blackholed first address cannot starve
// subsequent failover addresses.
func partialDeadline(now, deadline time.Time, addrsRemaining int) time.Time {
	if deadline.IsZero() || addrsRemaining <= 1 {
		return deadline
	}
	timeRemaining := deadline.Sub(now)
	if timeRemaining <= 0 {
		return deadline
	}
	timeout := timeRemaining / time.Duration(addrsRemaining)
	const saneMinimum = 2 * time.Second
	if timeout < saneMinimum {
		if half := timeRemaining / 2; saneMinimum > half {
			if timeout < half {
				timeout = half
			}
		} else {
			timeout = saneMinimum
		}
	}
	return now.Add(timeout)
}

// selectInterfaceBindAddr chooses an interface address formatted with
// net.JoinHostPort matching the address family of remoteIP (IPv6 when remoteIP
// is non-nil and not IPv4; IPv4 otherwise).
func selectInterfaceBindAddr(device string, flags net.Flags, addrs []net.Addr, remoteIP net.IP) (string, error) {
	wantIPv6 := remoteIP != nil && remoteIP.To4() == nil
	allowLoopback := (remoteIP == nil && flags&net.FlagLoopback != 0) || (remoteIP != nil && remoteIP.IsLoopback())
	wantLinkLocal := remoteIP != nil && remoteIP.IsLinkLocalUnicast()
	wantPrivate := remoteIP != nil && remoteIP.IsPrivate()

	var fallbackIPv4 net.IP
	var fallbackIPv6 net.IP

	for _, addr := range addrs {
		var ip net.IP
		switch v := addr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if ip.IsLoopback() && !allowLoopback {
			continue
		}

		if wantIPv6 {
			if ip.To4() != nil || ip.To16() == nil {
				continue
			}
			if ip.IsLinkLocalUnicast() {
				if wantLinkLocal {
					return net.JoinHostPort(ip.String()+"%"+device, "0"), nil
				}
				continue
			}
			if wantLinkLocal {
				continue
			}
			if ip.IsPrivate() != wantPrivate {
				if fallbackIPv6 == nil {
					fallbackIPv6 = ip
				}
				continue
			}
			return net.JoinHostPort(ip.String(), "0"), nil
		}

		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		if wantLinkLocal {
			if ip4.IsLinkLocalUnicast() {
				return net.JoinHostPort(ip4.String(), "0"), nil
			}
			if fallbackIPv4 == nil {
				fallbackIPv4 = ip4
			}
			continue
		}
		if ip4.IsLinkLocalUnicast() {
			if fallbackIPv4 == nil {
				fallbackIPv4 = ip4
			}
			continue
		}
		return net.JoinHostPort(ip4.String(), "0"), nil
	}

	if wantIPv6 && fallbackIPv6 != nil {
		return net.JoinHostPort(fallbackIPv6.String(), "0"), nil
	}
	if !wantIPv6 && fallbackIPv4 != nil {
		return net.JoinHostPort(fallbackIPv4.String(), "0"), nil
	}

	if wantIPv6 {
		return "", fmt.Errorf("no usable IPv6 address on interface %q", device)
	}
	return "", fmt.Errorf("no usable IPv4 address on interface %q", device)
}
