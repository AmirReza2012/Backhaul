package network

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/musix/backhaul/config"
)

func TestParseBindTarget(t *testing.T) {
	tests := []struct {
		name          string
		input         string
		wantKind      BindKind
		wantLocalAddr string
		wantDevice    string
		wantZone      string
	}{
		{
			name:     "empty",
			input:    "",
			wantKind: BindNone,
		},
		{
			name:     "whitespace only",
			input:    "   \t ",
			wantKind: BindNone,
		},
		{
			name:          "ipv4 literal",
			input:         "127.0.0.1",
			wantKind:      BindIP,
			wantLocalAddr: "127.0.0.1:0",
		},
		{
			name:          "ipv4 literal with whitespace",
			input:         " 192.0.2.10 ",
			wantKind:      BindIP,
			wantLocalAddr: "192.0.2.10:0",
		},
		{
			name:          "ipv6 loopback literal",
			input:         "::1",
			wantKind:      BindIP,
			wantLocalAddr: "[::1]:0",
		},
		{
			name:          "bracketed ipv6 loopback literal",
			input:         "[::1]",
			wantKind:      BindIP,
			wantLocalAddr: "[::1]:0",
		},
		{
			name:          "ipv6 global literal",
			input:         "2001:db8::1",
			wantKind:      BindIP,
			wantLocalAddr: "[2001:db8::1]:0",
		},
		{
			name:          "bracketed ipv6 global literal",
			input:         "[2001:db8::1]",
			wantKind:      BindIP,
			wantLocalAddr: "[2001:db8::1]:0",
		},
		{
			name:          "zoned ipv6 link-local literal",
			input:         "fe80::1%eth0",
			wantKind:      BindIP,
			wantLocalAddr: "[fe80::1%eth0]:0",
			wantZone:      "eth0",
		},
		{
			name:          "bracketed zoned ipv6 link-local literal",
			input:         "[fe80::1%eth0]",
			wantKind:      BindIP,
			wantLocalAddr: "[fe80::1%eth0]:0",
			wantZone:      "eth0",
		},
		{
			name:          "ipv4-mapped ipv6 literal",
			input:         "::ffff:192.0.2.1",
			wantKind:      BindIP,
			wantLocalAddr: "192.0.2.1:0",
		},
		{
			name:       "wireguard device name",
			input:      "mlv-fra",
			wantKind:   BindDevice,
			wantDevice: "mlv-fra",
		},
		{
			name:       "warp device name",
			input:      "warp",
			wantKind:   BindDevice,
			wantDevice: "warp",
		},
		{
			name:       "eth0 with surrounding whitespace",
			input:      " eth0 ",
			wantKind:   BindDevice,
			wantDevice: "eth0",
		},
		{
			name:       "bracketed non-ip stays device",
			input:      "[not-an-ip]",
			wantKind:   BindDevice,
			wantDevice: "[not-an-ip]",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseBindTarget(tc.input)
			if got.Kind != tc.wantKind {
				t.Fatalf("ParseBindTarget(%q).Kind = %v, want %v", tc.input, got.Kind, tc.wantKind)
			}
			if got.LocalAddr != tc.wantLocalAddr {
				t.Fatalf("ParseBindTarget(%q).LocalAddr = %q, want %q", tc.input, got.LocalAddr, tc.wantLocalAddr)
			}
			if got.Device != tc.wantDevice {
				t.Fatalf("ParseBindTarget(%q).Device = %q, want %q", tc.input, got.Device, tc.wantDevice)
			}
			if got.Zone != tc.wantZone {
				t.Fatalf("ParseBindTarget(%q).Zone = %q, want %q", tc.input, got.Zone, tc.wantZone)
			}
		})
	}
}

func TestDialNetworkForBind(t *testing.T) {
	tests := []struct {
		base  string
		iface string
		want  string
	}{
		{"tcp", "", "tcp"},
		{"tcp", "mlv-fra", "tcp"},
		{"tcp", "127.0.0.1", "tcp4"},
		{"tcp", "::1", "tcp6"},
		{"tcp", "[2001:db8::1]", "tcp6"},
		{"tcp", "fe80::1%eth0", "tcp6"},
		{"udp", "", "udp"},
		{"udp", "warp", "udp"},
		{"udp", "192.0.2.5", "udp4"},
		{"udp", "2001:db8::5", "udp6"},
		{"tcp4", "::1", "tcp4"},
	}

	for _, tc := range tests {
		got := dialNetworkForBind(tc.base, ParseBindTarget(tc.iface))
		if got != tc.want {
			t.Errorf("dialNetworkForBind(%q, %q) = %q, want %q", tc.base, tc.iface, got, tc.want)
		}
	}
}

func TestPrepareDialBinding_IPLiterals(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		addr, ctrl, err := PrepareDialBinding("tcp", net.ParseIP("127.0.0.1"), "")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if addr != nil || ctrl != nil {
			t.Fatalf("expected nil addr and control, got addr=%v ctrl=%v", addr, ctrl != nil)
		}
	})

	t.Run("ipv4 tcp", func(t *testing.T) {
		addr, ctrl, err := PrepareDialBinding("tcp4", net.ParseIP("127.0.0.1"), "127.0.0.1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ctrl != nil {
			t.Fatalf("expected nil control for IP literal")
		}
		tcpAddr, ok := addr.(*net.TCPAddr)
		if !ok {
			t.Fatalf("expected *net.TCPAddr, got %T", addr)
		}
		if tcpAddr.String() != "127.0.0.1:0" {
			t.Fatalf("got %q, want 127.0.0.1:0", tcpAddr.String())
		}
	})

	t.Run("ipv6 tcp", func(t *testing.T) {
		addr, ctrl, err := PrepareDialBinding("tcp6", net.ParseIP("::1"), "::1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ctrl != nil {
			t.Fatalf("expected nil control for IP literal")
		}
		tcpAddr, ok := addr.(*net.TCPAddr)
		if !ok {
			t.Fatalf("expected *net.TCPAddr, got %T", addr)
		}
		if tcpAddr.String() != "[::1]:0" {
			t.Fatalf("got %q, want [::1]:0", tcpAddr.String())
		}
	})

	t.Run("ipv6 udp", func(t *testing.T) {
		addr, ctrl, err := PrepareDialBinding("udp6", net.ParseIP("2001:db8::2"), "2001:db8::1")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ctrl != nil {
			t.Fatalf("expected nil control for IP literal")
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			t.Fatalf("expected *net.UDPAddr, got %T", addr)
		}
		if udpAddr.String() != "[2001:db8::1]:0" {
			t.Fatalf("got %q, want [2001:db8::1]:0", udpAddr.String())
		}
	})
}

func TestSelectInterfaceBindAddr(t *testing.T) {
	mustCIDR := func(s string) net.Addr {
		ip, ipNet, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", s, err)
		}
		ipNet.IP = ip
		return ipNet
	}

	dualStackAddrs := []net.Addr{
		mustCIDR("10.0.0.5/24"),
		mustCIDR("fe80::1/64"),
		mustCIDR("2001:db8::5/64"),
	}

	tests := []struct {
		name      string
		device    string
		flags     net.Flags
		addrs     []net.Addr
		remoteIP  net.IP
		want      string
		wantError bool
	}{
		{
			name:     "ipv4 remote selects ipv4",
			device:   "en0",
			flags:    net.FlagUp,
			addrs:    dualStackAddrs,
			remoteIP: net.ParseIP("1.1.1.1"),
			want:     "10.0.0.5:0",
		},
		{
			name:     "global ipv6 remote skips link-local",
			device:   "en0",
			flags:    net.FlagUp,
			addrs:    dualStackAddrs,
			remoteIP: net.ParseIP("2606:4700::1111"),
			want:     "[2001:db8::5]:0",
		},
		{
			name:     "global ipv6 remote prefers GUA over ULA",
			device:   "en0",
			flags:    net.FlagUp,
			addrs:    []net.Addr{mustCIDR("fd00::1/64"), mustCIDR("2001:db8::5/64")},
			remoteIP: net.ParseIP("2606:4700::1111"),
			want:     "[2001:db8::5]:0",
		},
		{
			name:     "ULA ipv6 remote prefers ULA over GUA",
			device:   "en0",
			flags:    net.FlagUp,
			addrs:    []net.Addr{mustCIDR("2001:db8::5/64"), mustCIDR("fd00::1/64")},
			remoteIP: net.ParseIP("fd00::2"),
			want:     "[fd00::1]:0",
		},
		{
			name:     "global ipv6 remote falls back to ULA if no GUA",
			device:   "wg0",
			flags:    net.FlagUp,
			addrs:    []net.Addr{mustCIDR("fd00::1/64")},
			remoteIP: net.ParseIP("2606:4700::1111"),
			want:     "[fd00::1]:0",
		},
		{
			name:     "link-local ipv6 remote selects link-local with zone",
			device:   "en0",
			flags:    net.FlagUp,
			addrs:    dualStackAddrs,
			remoteIP: net.ParseIP("fe80::2"),
			want:     "[fe80::1%en0]:0",
		},
		{
			name:      "only link-local ipv6 fails for global ipv6 remote",
			device:    "en0",
			flags:     net.FlagUp,
			addrs:     []net.Addr{mustCIDR("10.0.0.5/24"), mustCIDR("fe80::1/64")},
			remoteIP:  net.ParseIP("2606:4700::1111"),
			wantError: true,
		},
		{
			name:      "ipv6-only interface fails for ipv4 remote",
			device:    "utun0",
			flags:     net.FlagUp,
			addrs:     []net.Addr{mustCIDR("2001:db8::5/64")},
			remoteIP:  net.ParseIP("1.1.1.1"),
			wantError: true,
		},
		{
			name:     "loopback interface ipv4",
			device:   "lo0",
			flags:    net.FlagUp | net.FlagLoopback,
			addrs:    []net.Addr{mustCIDR("127.0.0.1/8"), mustCIDR("::1/128")},
			remoteIP: net.ParseIP("127.0.0.1"),
			want:     "127.0.0.1:0",
		},
		{
			name:     "loopback interface ipv6",
			device:   "lo0",
			flags:    net.FlagUp | net.FlagLoopback,
			addrs:    []net.Addr{mustCIDR("127.0.0.1/8"), mustCIDR("::1/128")},
			remoteIP: net.ParseIP("::1"),
			want:     "[::1]:0",
		},
		{
			name:      "loopback interface refuses 127.0.0.1 for global ipv4 remote",
			device:    "lo0",
			flags:     net.FlagUp | net.FlagLoopback,
			addrs:     []net.Addr{mustCIDR("127.0.0.1/8")},
			remoteIP:  net.ParseIP("1.1.1.1"),
			wantError: true,
		},
		{
			name:     "loopback interface selects routable ipv4 alias for global remote",
			device:   "lo0",
			flags:    net.FlagUp | net.FlagLoopback,
			addrs:    []net.Addr{mustCIDR("127.0.0.1/8"), mustCIDR("198.51.100.1/32")},
			remoteIP: net.ParseIP("1.1.1.1"),
			want:     "198.51.100.1:0",
		},
		{
			name:      "loopback interface refuses ::1 for global ipv6 remote",
			device:    "lo0",
			flags:     net.FlagUp | net.FlagLoopback,
			addrs:     []net.Addr{mustCIDR("::1/128")},
			remoteIP:  net.ParseIP("2606:4700::1111"),
			wantError: true,
		},
		{
			name:     "skips loopback on non-loopback interface",
			device:   "en0",
			flags:    net.FlagUp,
			addrs:    []net.Addr{mustCIDR("127.0.0.1/8"), mustCIDR("10.0.0.8/24")},
			remoteIP: net.ParseIP("8.8.8.8"),
			want:     "10.0.0.8:0",
		},
		{
			name:     "prefers routable ipv4 over link-local ipv4",
			device:   "wg0",
			flags:    net.FlagUp | net.FlagPointToPoint,
			addrs:    []net.Addr{mustCIDR("169.254.1.2/30"), mustCIDR("10.64.0.2/32")},
			remoteIP: net.ParseIP("1.1.1.1"),
			want:     "10.64.0.2:0",
		},
		{
			name:     "falls back to link-local ipv4 when only link-local exists",
			device:   "wg0",
			flags:    net.FlagUp | net.FlagPointToPoint,
			addrs:    []net.Addr{mustCIDR("169.254.1.2/30")},
			remoteIP: net.ParseIP("1.1.1.1"),
			want:     "169.254.1.2:0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectInterfaceBindAddr(tc.device, tc.flags, tc.addrs, tc.remoteIP)
			if tc.wantError {
				if err == nil {
					t.Fatalf("expected error, got addr %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPartialDeadline(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	if got := partialDeadline(now, time.Time{}, 3); !got.IsZero() {
		t.Fatalf("zero deadline = %v, want zero", got)
	}

	dl := now.Add(10 * time.Second)
	if got := partialDeadline(now, dl, 1); !got.Equal(dl) {
		t.Fatalf("single candidate = %v, want %v", got, dl)
	}

	if got := partialDeadline(now, dl, 2); got.Sub(now) != 5*time.Second {
		t.Fatalf("10s / 2 = %v, want 5s", got.Sub(now))
	}

	if got := partialDeadline(now, dl, 10); got.Sub(now) != 2*time.Second {
		t.Fatalf("10s / 10 = %v, want 2s floor", got.Sub(now))
	}

	short := now.Add(1 * time.Second)
	if got := partialDeadline(now, short, 2); got.Sub(now) != 500*time.Millisecond {
		t.Fatalf("1s / 2 = %v, want 500ms (must leave room for fallback)", got.Sub(now))
	}
}

func TestResolveWebSocketDialAddr(t *testing.T) {
	tests := []struct {
		name      string
		addr      string
		edgeIP    string
		want      string
		wantError bool
	}{
		{
			name:   "no edge ip preserves ipv4 addr",
			addr:   "198.51.100.1:443",
			edgeIP: "",
			want:   "198.51.100.1:443",
		},
		{
			name:   "no edge ip preserves ipv6 addr",
			addr:   "[2001:db8::1]:443",
			edgeIP: "",
			want:   "[2001:db8::1]:443",
		},
		{
			name:   "ipv4 edge ip",
			addr:   "tunnel.example.com:8443",
			edgeIP: "188.114.96.0",
			want:   "188.114.96.0:8443",
		},
		{
			name:   "bare ipv6 edge ip",
			addr:   "tunnel.example.com:443",
			edgeIP: "2606:4700::1",
			want:   "[2606:4700::1]:443",
		},
		{
			name:   "bracketed ipv6 edge ip",
			addr:   "tunnel.example.com:443",
			edgeIP: "[2606:4700::1]",
			want:   "[2606:4700::1]:443",
		},
		{
			name:   "ipv6 addr with ipv6 edge ip",
			addr:   "[2001:db8::1]:8443",
			edgeIP: "2606:4700::1",
			want:   "[2606:4700::1]:8443",
		},
		{
			name:      "invalid addr without port",
			addr:      "tunnel.example.com",
			edgeIP:    "188.114.96.0",
			wantError: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveWebSocketDialAddr(tc.addr, tc.edgeIP)
			if tc.wantError {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("resolveWebSocketDialAddr(%q, %q) = %q, want %q", tc.addr, tc.edgeIP, got, tc.want)
			}
		})
	}
}

func TestTcpDialer_LoopbackIPBinding(t *testing.T) {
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

	conn, err := TcpDialer(context.Background(), ln.Addr().String(), "127.0.0.1", 2*time.Second, 30*time.Second, true, 1, 0, 0, 0)
	if err != nil {
		t.Fatalf("TcpDialer with 127.0.0.1 failed: %v", err)
	}
	defer conn.Close()

	serverConn := <-accepted
	defer serverConn.Close()

	localAddr, ok := conn.LocalAddr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("expected *net.TCPAddr, got %T", conn.LocalAddr())
	}
	if !localAddr.IP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("local IP = %v, want 127.0.0.1", localAddr.IP)
	}
}

func TestTcpDialer_IPv6LoopbackBinding(t *testing.T) {
	for _, bindIface := range []string{"::1", "[::1]"} {
		t.Run(bindIface, func(t *testing.T) {
			ln, err := net.Listen("tcp6", "[::1]:0")
			if err != nil {
				t.Skipf("IPv6 loopback unavailable: %v", err)
			}
			defer ln.Close()

			accepted := make(chan net.Conn, 1)
			go func() {
				conn, err := ln.Accept()
				if err == nil {
					accepted <- conn
				}
			}()

			conn, err := TcpDialer(context.Background(), ln.Addr().String(), bindIface, 2*time.Second, 30*time.Second, true, 1, 0, 0, 0)
			if err != nil {
				t.Fatalf("TcpDialer with %q failed: %v", bindIface, err)
			}
			defer conn.Close()

			serverConn := <-accepted
			defer serverConn.Close()

			localAddr, ok := conn.LocalAddr().(*net.TCPAddr)
			if !ok {
				t.Fatalf("expected *net.TCPAddr, got %T", conn.LocalAddr())
			}
			if !localAddr.IP.Equal(net.ParseIP("::1")) {
				t.Fatalf("local IP = %v, want ::1", localAddr.IP)
			}
		})
	}
}

func TestTcpDialer_ControlErrorPropagation(t *testing.T) {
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

	// TCP_MAXSEG = 1 is below the minimum valid MSS and causes setsockopt to fail
	// with EINVAL. Before fixing Control error propagation, s.Control's nil return
	// overwrote the inner setsockopt error and this dial succeeded silently.
	conn, err := TcpDialer(context.Background(), ln.Addr().String(), "127.0.0.1", 2*time.Second, 30*time.Second, true, 1, 0, 0, 1)
	if conn != nil {
		conn.Close()
	}
	if err == nil {
		t.Fatalf("expected error from invalid TCP_MAXSEG, got nil")
	}
	if !strings.Contains(err.Error(), "failed to set MSS") {
		t.Fatalf("expected error mentioning failed to set MSS, got: %v", err)
	}
	if !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("expected error wrapping EINVAL, got: %v", err)
	}
}

func TestTcpDialer_RetryCancellation(t *testing.T) {
	// Dial a closed loopback port with 3 retries; cancellation must abort the
	// 1s+2s retry backoff promptly.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	conn, err := TcpDialer(ctx, closedAddr, "127.0.0.1", 2*time.Second, 30*time.Second, true, 3, 0, 0, 0)
	elapsed := time.Since(start)
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("retry cancellation took %v, expected < 500ms", elapsed)
	}
}

func TestUdpDialer_LoopbackIPBinding(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	defer pc.Close()

	conn, err := UdpDialer(context.Background(), pc.LocalAddr().String(), "127.0.0.1", 2*time.Second)
	if err != nil {
		t.Fatalf("UdpDialer with 127.0.0.1 failed: %v", err)
	}
	defer conn.Close()

	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("expected *net.UDPAddr, got %T", conn.LocalAddr())
	}
	if !localAddr.IP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("local IP = %v, want 127.0.0.1", localAddr.IP)
	}

	msg := []byte("ping")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write udp: %v", err)
	}

	if err := pc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buf := make([]byte, 16)
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("read udp: %v", err)
	}
	if string(buf[:n]) != "ping" {
		t.Fatalf("received %q, want %q", string(buf[:n]), "ping")
	}
}

func TestUdpDialer_IPv6LoopbackBinding(t *testing.T) {
	for _, bindIface := range []string{"::1", "[::1]"} {
		t.Run(bindIface, func(t *testing.T) {
			pc, err := net.ListenPacket("udp6", "[::1]:0")
			if err != nil {
				t.Skipf("IPv6 loopback unavailable: %v", err)
			}
			defer pc.Close()

			conn, err := UdpDialer(context.Background(), pc.LocalAddr().String(), bindIface, 2*time.Second)
			if err != nil {
				t.Fatalf("UdpDialer with %q failed: %v", bindIface, err)
			}
			defer conn.Close()

			localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
			if !ok {
				t.Fatalf("expected *net.UDPAddr, got %T", conn.LocalAddr())
			}
			if !localAddr.IP.Equal(net.ParseIP("::1")) {
				t.Fatalf("local IP = %v, want ::1", localAddr.IP)
			}

			if _, err := conn.Write([]byte("ping6")); err != nil {
				t.Fatalf("write udp6: %v", err)
			}
			if err := pc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatalf("set deadline: %v", err)
			}
			buf := make([]byte, 16)
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("read udp6: %v", err)
			}
			if string(buf[:n]) != "ping6" {
				t.Fatalf("received %q, want %q", string(buf[:n]), "ping6")
			}
		})
	}
}

func TestWebSocketDialer_EdgeIPAndBind(t *testing.T) {
	tests := []struct {
		name      string
		network   string
		listen    string
		edgeIP    string
		bindIface string
	}{
		{
			name:      "ipv4 edge_ip and local bind",
			network:   "tcp4",
			listen:    "127.0.0.1:0",
			edgeIP:    "127.0.0.1",
			bindIface: "127.0.0.1",
		},
		{
			name:      "ipv6 bare edge_ip and local bind",
			network:   "tcp6",
			listen:    "[::1]:0",
			edgeIP:    "::1",
			bindIface: "::1",
		},
		{
			name:      "ipv6 bracketed edge_ip and local bind",
			network:   "tcp6",
			listen:    "[::1]:0",
			edgeIP:    "[::1]",
			bindIface: "[::1]",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen(tc.network, tc.listen)
			if err != nil {
				if tc.network == "tcp6" {
					t.Skipf("IPv6 loopback unavailable: %v", err)
				}
				t.Fatalf("listen %s: %v", tc.network, err)
			}
			defer ln.Close()

			_, port, err := net.SplitHostPort(ln.Addr().String())
			if err != nil {
				t.Fatalf("SplitHostPort: %v", err)
			}

			gotHost := make(chan string, 1)
			upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
			srv := &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					gotHost <- r.Host
					c, err := upgrader.Upgrade(w, r, nil)
					if err != nil {
						return
					}
					defer c.Close()
					_, _, _ = c.ReadMessage()
				}),
			}
			go func() { _ = srv.Serve(ln) }()
			defer srv.Close()

			fakeDomainAddr := net.JoinHostPort("cdn-origin.invalid", port)
			wsConn, err := WebSocketDialer(context.Background(), fakeDomainAddr, tc.edgeIP, tc.bindIface, "/channel", 2*time.Second, 30*time.Second, true, "secret", config.WS, 1, 0, 0)
			if err != nil {
				t.Fatalf("WebSocketDialer failed: %v", err)
			}
			defer wsConn.Close()

			select {
			case h := <-gotHost:
				if h != fakeDomainAddr {
					t.Fatalf("HTTP Host header = %q, want %q", h, fakeDomainAddr)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for HTTP Host header")
			}
		})
	}
}

func TestWebSocketDialer_RetryCancellation(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	conn, err := WebSocketDialer(ctx, closedAddr, "", "127.0.0.1", "/channel", 2*time.Second, 30*time.Second, true, "tok", config.WS, 3, 0, 0)
	elapsed := time.Since(start)
	if conn != nil {
		conn.Close()
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("retry cancellation took %v, expected < 500ms", elapsed)
	}
}
