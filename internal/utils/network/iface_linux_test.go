//go:build linux

package network

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/musix/backhaul/config"
	"golang.org/x/sys/unix"
)

func TestTcpDialer_InvalidDeviceFailsClosed(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	conn, err := TcpDialer(context.Background(), ln.Addr().String(), "nonexistent99", 2*time.Second, 30*time.Second, true, 1, 0, 0, 0)
	if conn != nil {
		conn.Close()
	}
	if err == nil {
		t.Fatalf("expected error binding to nonexistent device, got nil")
	}
	if !errors.Is(err, syscall.ENODEV) {
		t.Fatalf("expected ENODEV error, got: %v", err)
	}
}

func TestUdpDialer_InvalidDeviceFailsClosed(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	defer pc.Close()

	conn, err := UdpDialer(context.Background(), pc.LocalAddr().String(), "nonexistent99", 2*time.Second)
	if conn != nil {
		conn.Close()
	}
	if err == nil {
		t.Fatalf("expected error binding UDP socket to nonexistent device, got nil")
	}
	if !errors.Is(err, syscall.ENODEV) {
		t.Fatalf("expected ENODEV error, got: %v", err)
	}
}

func TestWebSocketDialer_InvalidDeviceFailsClosed(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	conn, err := WebSocketDialer(context.Background(), ln.Addr().String(), "", "nonexistent99", "/channel", 2*time.Second, 30*time.Second, true, "tok", config.WS, 1, 0, 0)
	if conn != nil {
		conn.Close()
	}
	if err == nil {
		t.Fatalf("expected error binding WebSocket dialer to nonexistent device, got nil")
	}
	if !errors.Is(err, syscall.ENODEV) {
		t.Fatalf("expected ENODEV error, got: %v", err)
	}
}

func TestTcpDialer_BindToLoopbackDevice(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	conn, err := TcpDialer(context.Background(), ln.Addr().String(), "lo", 2*time.Second, 30*time.Second, true, 1, 0, 0, 0)
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("SO_BINDTODEVICE requires privilege in this environment: %v", err)
		}
		t.Fatalf("TcpDialer bound to lo failed: %v", err)
	}
	defer conn.Close()

	serverConn := <-accepted
	defer serverConn.Close()

	rawConn, err := conn.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}

	var boundDev string
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		boundDev, sockErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	}); err != nil {
		t.Fatalf("rawConn.Control: %v", err)
	}
	if sockErr != nil {
		t.Fatalf("getsockopt SO_BINDTODEVICE: %v", sockErr)
	}
	if strings.TrimRight(boundDev, "\x00") != "lo" {
		t.Fatalf("SO_BINDTODEVICE = %q, want %q", boundDev, "lo")
	}
}

func TestUdpDialer_BindToLoopbackDevice(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	defer pc.Close()

	conn, err := UdpDialer(context.Background(), pc.LocalAddr().String(), "lo", 2*time.Second)
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("SO_BINDTODEVICE requires privilege in this environment: %v", err)
		}
		t.Fatalf("UdpDialer bound to lo failed: %v", err)
	}
	defer conn.Close()

	rawConn, err := conn.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}

	var boundDev string
	var sockErr error
	if err := rawConn.Control(func(fd uintptr) {
		boundDev, sockErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	}); err != nil {
		t.Fatalf("rawConn.Control: %v", err)
	}
	if sockErr != nil {
		t.Fatalf("getsockopt SO_BINDTODEVICE: %v", sockErr)
	}
	if strings.TrimRight(boundDev, "\x00") != "lo" {
		t.Fatalf("SO_BINDTODEVICE = %q, want %q", boundDev, "lo")
	}
}
