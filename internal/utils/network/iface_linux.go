//go:build linux

package network

import (
	"context"
	"fmt"
	"net"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func prepareDeviceBinding(_ string, _ net.IP, device string) (net.Addr, func(network, address string, c syscall.RawConn) error, error) {
	if device == "" {
		return nil, nil, nil
	}
	// Linux SO_BINDTODEVICE silently truncates names >= IFNAMSIZ (16) and treats
	// a leading NUL byte as unbind (failing open). Reject both explicitly.
	if len(device) >= unix.IFNAMSIZ || strings.IndexByte(device, 0) >= 0 {
		return nil, nil, fmt.Errorf("invalid network device name %q", device)
	}

	control := func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			if err := unix.BindToDevice(int(fd), device); err != nil {
				sockErr = fmt.Errorf("failed to bind socket to device %q: %w", device, err)
			}
		}); err != nil {
			return err
		}
		return sockErr
	}

	return nil, control, nil
}

func dialDeviceContext(
	ctx context.Context,
	baseNetwork string,
	remoteAddress string,
	device string,
	_ time.Duration,
	buildDialer func(localAddr net.Addr, bindControl func(network, address string, c syscall.RawConn) error) *net.Dialer,
) (net.Conn, error) {
	localAddr, bindControl, err := prepareDeviceBinding(baseNetwork, nil, device)
	if err != nil {
		return nil, err
	}
	return buildDialer(localAddr, bindControl).DialContext(ctx, baseNetwork, remoteAddress)
}
