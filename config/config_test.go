package config

import (
	"testing"
	"time"

	"github.com/BurntSushi/toml"
)

func TestTOMLMultiPathAndMultiSNIParsing(t *testing.T) {
	raw := `
[server]
bind_addr = "127.0.0.1:20533"
transport = "wssmux"
token = "secret"
heartbeat = 15
heartbeat_timeout = 35
spillover = false
web_addr = "127.0.0.1:2061"
web_port = 9999

[[server.tls_certs]]
sni = "cp.parsabr.com"
cert = "/certs/cp/server.crt"
key = "/certs/cp/server.key"

[[server.tls_certs]]
sni = "mail.parsabr.com"
cert = "/certs/mail/server.crt"
key = "/certs/mail/server.key"

[client]
transport = "wssmux"
remote_addr = "cp.parsabr.com:443"
token = "secret"
connection_pool = 4
web_addr = "127.0.0.1:2062"

[[client.paths]]
name = "mlv-ip1"
iface = "mlv-fra"
edge_ip = "91.239.192.17"
priority = 1
weight = 2
connection_pool = 4

[[client.paths]]
name = "direct-ip2"
iface = "eth0"
remote_addr = "mail.parsabr.com:443"
edge_ip = "81.12.81.42"
priority = 2
connection_pool = 1
max_pool = 8
`

	var cfg Config
	if _, err := toml.Decode(raw, &cfg); err != nil {
		t.Fatalf("toml.Decode failed: %v", err)
	}

	if cfg.Server.SpilloverEnabled() {
		t.Fatalf("expected SpilloverEnabled() == false when explicitly set")
	}
	if got := cfg.Server.ListenWebAddr(); got != "127.0.0.1:2061" {
		t.Fatalf("Server.ListenWebAddr() = %q, want 127.0.0.1:2061", got)
	}
	if got := cfg.Server.EffectiveHeartbeatTimeout(); got != 35*time.Second {
		t.Fatalf("Server.EffectiveHeartbeatTimeout() = %s, want 35s", got)
	}
	if len(cfg.Server.TLSCerts) != 2 {
		t.Fatalf("len(Server.TLSCerts) = %d, want 2", len(cfg.Server.TLSCerts))
	}
	if cfg.Server.TLSCerts[1].SNI != "mail.parsabr.com" {
		t.Fatalf("TLSCerts[1].SNI = %q, want mail.parsabr.com", cfg.Server.TLSCerts[1].SNI)
	}

	if got := cfg.Client.ListenWebAddr(); got != "127.0.0.1:2062" {
		t.Fatalf("Client.ListenWebAddr() = %q, want 127.0.0.1:2062", got)
	}

	paths, err := cfg.Client.EffectivePaths()
	if err != nil {
		t.Fatalf("EffectivePaths failed: %v", err)
	}
	if len(paths) != 2 {
		t.Fatalf("len(paths) = %d, want 2", len(paths))
	}
	// Path 0 inherits top-level remote_addr and gets default max_pool >= 32.
	if paths[0].RemoteAddr != "cp.parsabr.com:443" {
		t.Fatalf("paths[0].RemoteAddr = %q, want cp.parsabr.com:443", paths[0].RemoteAddr)
	}
	if paths[0].Weight != 2 || paths[0].Priority != 1 || paths[0].MaxPool != 32 {
		t.Fatalf("unexpected paths[0]: %+v", paths[0])
	}
	// Path 1 keeps its explicit remote_addr, priority, pool, and max_pool.
	if paths[1].RemoteAddr != "mail.parsabr.com:443" || paths[1].Priority != 2 || paths[1].Weight != 1 || paths[1].ConnectionPool != 1 || paths[1].MaxPool != 8 {
		t.Fatalf("unexpected paths[1]: %+v", paths[1])
	}
}

func TestServerDefaultsAndHelpers(t *testing.T) {
	s := ServerConfig{Heartbeat: 10, WebPort: 2061}
	if !s.SpilloverEnabled() {
		t.Fatalf("expected SpilloverEnabled() default true")
	}
	if got := s.ListenWebAddr(); got != ":2061" {
		t.Fatalf("ListenWebAddr() = %q, want :2061", got)
	}
	if got := s.EffectiveHeartbeatTimeout(); got != 25*time.Second {
		t.Fatalf("EffectiveHeartbeatTimeout() = %s, want 25s", got)
	}

	empty := ServerConfig{}
	if got := empty.ListenWebAddr(); got != "" {
		t.Fatalf("empty ListenWebAddr() = %q, want empty", got)
	}
}

func TestEffectivePathsLegacyAndValidation(t *testing.T) {
	legacy := ClientConfig{
		RemoteAddr:     "bia2host.com:443",
		EdgeIP:         "109.122.251.244",
		BindIface:      "warp",
		ConnectionPool: 4,
	}
	paths, err := legacy.EffectivePaths()
	if err != nil {
		t.Fatalf("legacy EffectivePaths failed: %v", err)
	}
	if len(paths) != 1 || paths[0].Name != "default" || paths[0].BindIface != "warp" || paths[0].EdgeIP != "109.122.251.244" {
		t.Fatalf("unexpected legacy paths: %+v", paths)
	}

	dup := ClientConfig{
		RemoteAddr: "bia2host.com:443",
		Paths: []ClientPathConfig{
			{Name: "p1"},
			{Name: "p1"},
		},
	}
	if _, err := dup.EffectivePaths(); err == nil {
		t.Fatalf("expected error for duplicate path names")
	}

	missingRemote := ClientConfig{
		Paths: []ClientPathConfig{
			{Name: "p1", EdgeIP: "1.2.3.4"},
		},
	}
	if _, err := missingRemote.EffectivePaths(); err == nil {
		t.Fatalf("expected error for path without remote_addr")
	}

	clamped := ClientConfig{
		RemoteAddr: "bia2host.com:443",
		Paths: []ClientPathConfig{
			{ConnectionPool: 6, MaxPool: 2},
		},
	}
	paths, err = clamped.EffectivePaths()
	if err != nil {
		t.Fatalf("clamped EffectivePaths failed: %v", err)
	}
	if paths[0].Name != "path-1" || paths[0].MaxPool != 6 {
		t.Fatalf("expected auto name path-1 and clamped MaxPool=6, got %+v", paths[0])
	}
}
