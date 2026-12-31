//go:build linux

package network

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func prepareDeviceBinding(_ string, _ net.IP, device string) (net.Addr, func(network, address string, c syscall.RawConn) error, error) {
	if device == "" {
		return nil, nil, nil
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
