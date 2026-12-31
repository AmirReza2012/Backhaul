package config

import (
	"fmt"
	"net"
	"strings"
	"time"
)

// TransportType defines the type of transport.
type TransportType string

const (
	TCP    TransportType = "tcp"
	TCPMUX TransportType = "tcpmux"
	WS     TransportType = "ws"
	WSS    TransportType = "wss"
	WSMUX  TransportType = "wsmux"
	WSSMUX TransportType = "wssmux"
	UDP    TransportType = "udp"
)

// TLSCertConfig binds a TLS certificate/key pair to a specific SNI hostname.
type TLSCertConfig struct {
	SNI  string `toml:"sni"`
	Cert string `toml:"cert"`
	Key  string `toml:"key"`
}

// ClientPathConfig configures a single outbound tunnel path (interface + destination + SNI).
type ClientPathConfig struct {
	Name           string `toml:"name"`
	RemoteAddr     string `toml:"remote_addr"`
	EdgeIP         string `toml:"edge_ip"`
	BindIface      string `toml:"iface"`
	Priority       int    `toml:"priority"`
	Weight         int    `toml:"weight"`
	ConnectionPool int    `toml:"connection_pool"`
	MaxPool        int    `toml:"max_pool"`
}

// ServerConfig represents the configuration for the server.
type ServerConfig struct {
	BindAddr         string          `toml:"bind_addr"`
	Transport        TransportType   `toml:"transport"`
	Token            string          `toml:"token"`
	Nodelay          bool            `toml:"nodelay"`
	Keepalive        int             `toml:"keepalive_period"`
	ChannelSize      int             `toml:"channel_size"`
	LogLevel         string          `toml:"log_level"`
	Ports            []string        `toml:"ports"`
	PPROF            bool            `toml:"pprof"`
	MuxSession       int             `toml:"mux_session"`
	MuxVersion       int             `toml:"mux_version"`
	MaxFrameSize     int             `toml:"mux_framesize"`
	MaxReceiveBuffer int             `toml:"mux_recievebuffer"`
	MaxStreamBuffer  int             `toml:"mux_streambuffer"`
	Sniffer          bool            `toml:"sniffer"`
	WebPort          int             `toml:"web_port"`
	WebAddr          string          `toml:"web_addr"`
	SnifferLog       string          `toml:"sniffer_log"`
	TLSCertFile      string          `toml:"tls_cert"`
	TLSKeyFile       string          `toml:"tls_key"`
	TLSCerts         []TLSCertConfig `toml:"tls_certs"`
	Heartbeat        int             `toml:"heartbeat"`
	HeartbeatTimeout int             `toml:"heartbeat_timeout"`
	Spillover        *bool           `toml:"spillover"`
	MuxCon           int             `toml:"mux_con"`
	AcceptUDP        bool            `toml:"accept_udp"`
	SkipOptz         bool            `toml:"skip_optz"`
	MSS              int             `toml:"mss"`
	SO_RCVBUF        int             `toml:"so_rcvbuf"`
	SO_SNDBUF        int             `toml:"so_sndbuf"`
	ProxyProtocol    bool            `toml:"proxy_protocol"`
}

// SpilloverEnabled reports whether saturated higher-priority tiers spill over
// onto lower-priority tiers while scaling up. Defaults to true.
func (c *ServerConfig) SpilloverEnabled() bool {
	if c.Spillover == nil {
		return true
	}
	return *c.Spillover
}

// ListenWebAddr returns the HTTP monitoring listen address, or "" if disabled.
// Explicit web_addr takes precedence over web_port so loopback binds are supported.
func (c *ServerConfig) ListenWebAddr() string {
	if addr := strings.TrimSpace(c.WebAddr); addr != "" {
		return addr
	}
	if c.WebPort > 0 {
		return fmt.Sprintf(":%d", c.WebPort)
	}
	return ""
}

// EffectiveHeartbeatTimeout returns the per-path control-channel read timeout.
func (c *ServerConfig) EffectiveHeartbeatTimeout() time.Duration {
	if c.HeartbeatTimeout > 0 {
		return time.Duration(c.HeartbeatTimeout) * time.Second
	}
	hb := c.Heartbeat
	if hb < 1 {
		hb = 40
	}
	sec := hb*2 + 5
	if sec < 15 {
		sec = 15
	}
	return time.Duration(sec) * time.Second
}

// Validate checks multi-path, multi-SNI, heartbeat, and web_addr invariants.
func (c *ServerConfig) Validate() error {
	if c.HeartbeatTimeout < 0 {
		return fmt.Errorf("heartbeat_timeout must be >= 0 (got %d)", c.HeartbeatTimeout)
	}
	if c.HeartbeatTimeout > 0 {
		hb := c.Heartbeat
		if hb < 1 {
			hb = 40
		}
		if c.HeartbeatTimeout <= hb {
			return fmt.Errorf("heartbeat_timeout (%ds) must be greater than heartbeat (%ds)", c.HeartbeatTimeout, hb)
		}
	}
	if len(c.TLSCerts) > 0 && c.Transport != WSSMUX {
		return fmt.Errorf("[[server.tls_certs]] is only supported for wssmux transport (got %q)", c.Transport)
	}
	if strings.TrimSpace(c.WebAddr) != "" && c.Transport != WSMUX && c.Transport != WSSMUX {
		return fmt.Errorf("server web_addr is only supported for wsmux and wssmux transports (got %q)", c.Transport)
	}
	return nil
}

// ClientConfig represents the configuration for the client.
type ClientConfig struct {
	RemoteAddr       string             `toml:"remote_addr"`
	Transport        TransportType      `toml:"transport"`
	Token            string             `toml:"token"`
	ConnectionPool   int                `toml:"connection_pool"`
	RetryInterval    int                `toml:"retry_interval"`
	Nodelay          bool               `toml:"nodelay"`
	Keepalive        int                `toml:"keepalive_period"`
	LogLevel         string             `toml:"log_level"`
	PPROF            bool               `toml:"pprof"`
	MuxSession       int                `toml:"mux_session"`
	MuxVersion       int                `toml:"mux_version"`
	MaxFrameSize     int                `toml:"mux_framesize"`
	MaxReceiveBuffer int                `toml:"mux_recievebuffer"`
	MaxStreamBuffer  int                `toml:"mux_streambuffer"`
	Sniffer          bool               `toml:"sniffer"`
	WebPort          int                `toml:"web_port"`
	WebAddr          string             `toml:"web_addr"`
	SnifferLog       string             `toml:"sniffer_log"`
	DialTimeout      int                `toml:"dial_timeout"`
	AggressivePool   bool               `toml:"aggressive_pool"`
	EdgeIP           string             `toml:"edge_ip"`
	SkipOptz         bool               `toml:"skip_optz"`
	MSS              int                `toml:"mss"`
	SO_RCVBUF        int                `toml:"so_rcvbuf"`
	SO_SNDBUF        int                `toml:"so_sndbuf"`
	BindIface        string             `toml:"iface"`
	Paths            []ClientPathConfig `toml:"paths"`
}

// ListenWebAddr returns the HTTP monitoring listen address, or "" if disabled.
func (c *ClientConfig) ListenWebAddr() string {
	if addr := strings.TrimSpace(c.WebAddr); addr != "" {
		return addr
	}
	if c.WebPort > 0 {
		return fmt.Sprintf(":%d", c.WebPort)
	}
	return ""
}

func defaultMaxPool(pool int) int {
	if pool < 1 {
		pool = 1
	}
	maxPool := pool * 4
	if maxPool < 32 {
		maxPool = 32
	}
	return maxPool
}

// Validate checks client multi-path and web_addr invariants.
func (c *ClientConfig) Validate() error {
	if len(c.Paths) > 0 && c.Transport != WSMUX && c.Transport != WSSMUX {
		return fmt.Errorf("[[client.paths]] is only supported for wsmux and wssmux transports (got %q)", c.Transport)
	}
	if strings.TrimSpace(c.WebAddr) != "" && c.Transport != WSMUX && c.Transport != WSSMUX {
		return fmt.Errorf("client web_addr is only supported for wsmux and wssmux transports (got %q)", c.Transport)
	}
	if c.Transport == WSMUX || c.Transport == WSSMUX {
		if _, err := c.EffectivePaths(); err != nil {
			return err
		}
	}
	return nil
}

// EffectivePaths returns the normalized list of outbound paths for the client.
// When [[client.paths]] is omitted, a single "default" path is synthesized from
// the top-level remote_addr, edge_ip, iface, and connection_pool fields.
func (c *ClientConfig) EffectivePaths() ([]ClientPathConfig, error) {
	basePool := c.ConnectionPool
	if basePool < 1 {
		basePool = 1
	}

	if len(c.Paths) == 0 {
		remoteAddr := strings.TrimSpace(c.RemoteAddr)
		if remoteAddr == "" {
			return nil, fmt.Errorf("client requires remote_addr or at least one [[client.paths]] entry")
		}
		if _, _, err := net.SplitHostPort(remoteAddr); err != nil {
			return nil, fmt.Errorf("invalid remote_addr %q: %w", remoteAddr, err)
		}
		return []ClientPathConfig{
			{
				Name:           "default",
				RemoteAddr:     remoteAddr,
				EdgeIP:         strings.TrimSpace(c.EdgeIP),
				BindIface:      strings.TrimSpace(c.BindIface),
				Priority:       1,
				Weight:         1,
				ConnectionPool: basePool,
				MaxPool:        defaultMaxPool(basePool),
			},
		}, nil
	}

	seen := make(map[string]struct{}, len(c.Paths))
	out := make([]ClientPathConfig, 0, len(c.Paths))
	for i, raw := range c.Paths {
		p := ClientPathConfig{
			Name:           strings.TrimSpace(raw.Name),
			RemoteAddr:     strings.TrimSpace(raw.RemoteAddr),
			EdgeIP:         strings.TrimSpace(raw.EdgeIP),
			BindIface:      strings.TrimSpace(raw.BindIface),
			Priority:       raw.Priority,
			Weight:         raw.Weight,
			ConnectionPool: raw.ConnectionPool,
			MaxPool:        raw.MaxPool,
		}
		if p.Name == "" {
			p.Name = fmt.Sprintf("path-%d", i+1)
		}
		if _, exists := seen[p.Name]; exists {
			return nil, fmt.Errorf("duplicate client path name %q", p.Name)
		}
		seen[p.Name] = struct{}{}

		if p.RemoteAddr == "" {
			p.RemoteAddr = strings.TrimSpace(c.RemoteAddr)
		}
		if p.RemoteAddr == "" {
			return nil, fmt.Errorf("client path %q requires remote_addr", p.Name)
		}
		if _, _, err := net.SplitHostPort(p.RemoteAddr); err != nil {
			return nil, fmt.Errorf("client path %q has invalid remote_addr %q: %w", p.Name, p.RemoteAddr, err)
		}
		if p.Priority < 0 {
			return nil, fmt.Errorf("client path %q priority must be >= 0 (got %d)", p.Name, p.Priority)
		}
		if p.Priority == 0 {
			p.Priority = 1
		}
		if p.Weight < 0 {
			return nil, fmt.Errorf("client path %q weight must be >= 0 (got %d)", p.Name, p.Weight)
		}
		if p.Weight == 0 {
			p.Weight = 1
		}
		if p.ConnectionPool < 0 {
			return nil, fmt.Errorf("client path %q connection_pool must be >= 0 (got %d)", p.Name, p.ConnectionPool)
		}
		if p.ConnectionPool == 0 {
			p.ConnectionPool = basePool
		}
		if p.MaxPool < 0 {
			return nil, fmt.Errorf("client path %q max_pool must be >= 0 (got %d)", p.Name, p.MaxPool)
		}
		if p.MaxPool == 0 {
			p.MaxPool = defaultMaxPool(p.ConnectionPool)
		} else if p.MaxPool < p.ConnectionPool {
			p.MaxPool = p.ConnectionPool
		}

		out = append(out, p)
	}
	return out, nil
}

// Config represents the complete configuration, including both server and client settings.
type Config struct {
	Server ServerConfig `toml:"server"`
	Client ClientConfig `toml:"client"`
}
