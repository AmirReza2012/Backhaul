# Backhaul

Welcome to the **`Backhaul`** project! This is a fork of [Musixal/Backhaul](https://github.com/Musixal/Backhaul), a high-performance reverse tunneling solution optimized for handling massive concurrent connections through NAT and firewalls.

## Differences from Upstream (`Musixal/Backhaul`)

This fork adds containerization, true device-level outbound binding, and multi-path failover/observability for `wsmux`/`wssmux`:

* **Containerization & GHCR images**: Multi-arch (`linux/amd64`, `linux/arm64`) `Dockerfile` with native Go cross-compilation, `docker-compose.yml` (with hot-reload-safe directory mounts), and automated image builds published to `ghcr.io/amirreza2012/backhaul`.
* **True outbound interface binding (`iface`)**: All client transports (`tcp`, `tcpmux`, `ws`, `wss`, `wsmux`, `wssmux`, `udp`) accept `iface` as either a Linux device name (bound per-dial via `SO_BINDTODEVICE`, fail-closed so packets never leak onto another interface and surviving WireGuard IP changes) or an IPv4/IPv6 literal (`LocalAddr`), plus IPv6 `edge_ip` support on WebSocket transports.
* **Multi-path `wsmux` / `wssmux` (`[[client.paths]]`)**: A single client and server daemon can simultaneously use multiple outgoing interfaces, destination IPs (`edge_ip`), and SNIs (`remote_addr`) with priority tiers, weighted active-active load balancing within a tier, warm standby pools, automatic failover on hard disconnects or silent blackholes (`heartbeat_timeout`), saturation spillover (`spillover`), automatic failback, and server-coordinated idle session draining. Server listeners stay up across individual path disconnects (no server-wide restart).
* **Multi-SNI TLS (`[[server.tls_certs]]`)**: A single `wssmux` server can serve distinct per-SNI certificates (exact match or `*.domain` wildcard) via `GetCertificate`, with optional default `tls_cert`/`tls_key` fallback.
* **Per-path observability (`web_addr`, `/api/paths`, `/metrics`)**: Loopback-safe `web_addr` (for `wsmux`/`wssmux`) exposing per-path JSON status at `GET /api/paths` and Prometheus metrics (per-path up/down, active sessions/streams, EWMA heartbeat RTT, errors, active priority tier) at `GET /metrics`.

> **Note (`wsmux` / `wssmux` compatibility):** `wsmux`/`wssmux` uses per-path control headers, timestamped heartbeat RTT frames, and a post-upgrade tunnel ready byte, so upgrade both server and client together when running `wsmux`/`wssmux`. Single-path TOML configs remain supported and automatically map to a `"default"` path.

---

## Table of Contents

1. [Differences from Upstream](#differences-from-upstream-musixalbackhaul)
2. [Introduction](#introduction)
3. [Features](#features)
4. [Installation](#installation)
5. [Usage](#usage)
   - [Configuration Options](#configuration-options)
   - [Detailed Configuration](#detailed-configuration)
      - [TCP Configuration](#tcp-configuration)
      - [TCP Multiplexing Configuration](#tcp-multiplexing-configuration)
      - [UDP Configuration](#udp-configuration)
      - [WebSocket Configuration](#websocket-configuration)
      - [Secure WebSocket Configuration](#secure-websocket-configuration)
      - [WS Multiplexing Configuration](#ws-multiplexing-configuration)
      - [WSS Multiplexing Configuration](#wss-multiplexing-configuration)
   - [Multi-Path Observability (`/api/paths` & `/metrics`)](#multi-path-observability-apipaths--metrics)
6. [Generating a Self-Signed TLS Certificate with OpenSSL](#generating-a-self-signed-tls-certificate-with-openssl)
7. [Running with Docker](#running-with-docker)
8. [Running backhaul as a service](#running-backhaul-as-a-service)
9. [FAQ](#faq)
10. [Benchmark](#benchmark)
11. [License](#license)
12. [Donation](#donation)

---

## Introduction

This project offers a robust reverse tunneling solution to overcome NAT and firewall restrictions, supporting various transport protocols. It’s engineered for high efficiency and concurrency.


## Features

* **High Performance**: Optimized for handling massive concurrent connections efficiently.
* **Protocol Flexibility**: Supports TCP, WebSocket (WS), and Secure WebSocket (WSS) transports.
* **UDP over TCP**: Implements UDP traffic encapsulation and forwarding over a TCP connection for reliable delivery with built-in congestion control.
* **Multiplexing**: Enables multiple connections over a single transport with SMUX.
* **NAT & Firewall Bypass**: Overcomes restrictions with reverse tunneling.
* **Traffic Sniffing**: Optional network traffic monitoring with logging support.
* **Configurable Keepalive**: Adjustable keep-alive and heartbeat intervals for stable connections.
* **TLS Encryption**: Secure connections via WSS with support for custom TLS certificates.
* **Outbound Interface Binding**: Pin client dials to a specific network device (`SO_BINDTODEVICE` on Linux) or local IPv4/IPv6 address via `iface`.
* **Multi-Path Failover & Multi-SNI (`wsmux`/`wssmux`)**: Combine multiple interfaces, destination IPs, and SNIs in a single daemon with priority tiers, warm standby, saturation spillover, and per-SNI TLS certificates.
* **Web Interface & Prometheus Metrics**: Real-time monitoring with `/api/paths` JSON status and `/metrics` Prometheus exposition on loopback-safe `web_addr` (`wsmux`/`wssmux`).
* **Docker Support**: Prebuilt multi-arch images (`linux/amd64`, `linux/arm64`) and Docker Compose setup.
* **Hot Reload Configuration**: Supports dynamic configuration reloading without server restarts.


## Installation

1. **Download** the latest release from the [GitHub releases page](https://github.com/AmirReza2012/Backhaul/releases).
2. **Extract** the archive (adjust the `filename` if needed):  

   ```bash
   tar -xzf backhaul_linux_amd64.tar.gz
   ``` 
3. **Run** the executable:  

   ```bash
   ./backhaul -c config.toml
   ```
4. **Pull the Docker image** (see [Running with Docker](#running-with-docker)):

   ```bash
   docker pull ghcr.io/amirreza2012/backhaul:latest
   ```
5. Or **build from source**:  

   ```bash
   git clone https://github.com/AmirReza2012/Backhaul.git
   cd Backhaul
   go build -o backhaul .
   ./backhaul -c config.toml
   ```

## Usage

The main executable for this project is `backhaul`. It requires a TOML configuration file for both the server and client components.

### Configuration Options

To start using the solution, you'll need to configure both server and client components. Here’s how to set up basic configurations:

* **Server Configuration**

   Create a configuration file named `config.toml`:

    ```toml
    [server]# Local, IRAN
    bind_addr = "0.0.0.0:3080"    # Address and port for the server to listen on (mandatory).
    transport = "tcp"             # Protocol to use ("tcp", "tcpmux", "ws", "wss", "wsmux", "wssmux", "udp". mandatory).
    accept_udp = false            # Enable transferring UDP connections over TCP transport. (optional, default: false)
    token = "your_token"          # Authentication token for secure communication (optional).
    keepalive_period = 75         # Interval in seconds to send keep-alive packets.(optional, default: 75s)
    nodelay = false               # Enable TCP_NODELAY (optional, default: false).
    channel_size = 2048           # Tunnel and Local channel size. Excess connections are discarded. (optional, default: 2048).
    heartbeat = 40                # In seconds. Ping interval for tunnel stability. Min: 1s. (optional, default: 40s)
    # heartbeat_timeout = 85      # wsmux/wssmux: Per-path control read timeout in seconds; must be > heartbeat. (optional, default: max(2*heartbeat+5, 15))
    # spillover = true            # wsmux/wssmux: Spill new streams to lower-priority tiers when the active tier is saturated while scaling up. (optional, default: true)
    mux_con = 8                   # Mux concurrency. Number of concurrent streams per mux session (optional, default: 8).
    mux_version = 1               # SMUX protocol version (1 or 2). Version 2 is recommended for wsmux/wssmux. (optional)
    mux_framesize = 32768         # 32 KB. The maximum size of a frame that can be sent over a connection. (optional)
    mux_recievebuffer = 4194304   # 4 MB. The maximum buffer size for incoming data per connection. (optional)
    mux_streambuffer = 65536      # 64 KB. The maximum buffer size per individual stream within a connection. (optional)
    sniffer = false               # Enable or disable network sniffing for monitoring data. (optional, default false)
    web_port = 2060               # Port number for the web/monitoring interface on all interfaces. (optional, set to 0 to disable).
    # web_addr = "127.0.0.1:2060" # wsmux/wssmux only: Explicit monitoring bind address (takes precedence over web_port; safe for loopback-only /metrics & /api/paths).
    sniffer_log ="/root/log.json" # Filename used to store network traffic and usage data logs. (optional, default backhaul.json)
    tls_cert = "/root/server.crt" # Default TLS certificate file for wss/wssmux. (mandatory unless [[server.tls_certs]] is set on wssmux).
    tls_key = "/root/server.key"  # Default TLS private key file for wss/wssmux. (mandatory unless [[server.tls_certs]] is set on wssmux).
    log_level = "info"            # Log level ("panic", "fatal", "error", "warn", "info", "debug", "trace", optional, default: "info").
    skip_optz = true              # Skip sysctl TCP tuning performed by Backhaul (default: false; recommended true in Docker or host-tuned systems)
    mss = 1360                    # TCP/TCPMux: Maximum Segment Size in bytes; controls max TCP payload size to avoid fragmentation. (default: system-defined)
    so_rcvbuf = 4194304           # TCP/TCPMux: Socket receive buffer size (bytes); larger buffer allows higher throughput on receive side. (default: system-defined)
    so_sndbuf = 1048576           # TCP/TCPMux: Socket send buffer size (bytes); controls send queue size to manage outgoing data flow. (default: system-defined)

    # Optional per-SNI TLS certificates (wssmux only; exact hostname or "*.domain" wildcard).
    # [[server.tls_certs]]
    # sni = "cp.example.com"
    # cert = "/etc/backhaul-certs/cp.example.com/server.crt"
    # key = "/etc/backhaul-certs/cp.example.com/server.key"



    ports = [
    "443-600",                  # Listen on all ports in the range 443 to 600
    "443-600:5201",             # Listen on all ports in the range 443 to 600 and forward traffic to 5201
    "443-600=1.1.1.1:5201",     # Listen on all ports in the range 443 to 600 and forward traffic to 1.1.1.1:5201
    "443",                      # Listen on local port 443 and forward to remote port 443 (default forwarding).
    "4000=5000",                # Listen on local port 4000 (bind to all local IPs) and forward to remote port 5000.
    "127.0.0.2:443=5201",       # Bind to specific local IP (127.0.0.2), listen on port 443, and forward to remote port 5201.
    "443=1.1.1.1:5201",         # Listen on local port 443 and forward to a specific remote IP (1.1.1.1) on port 5201.
    "127.0.0.2:443=1.1.1.1:5201",  # Bind to specific local IP (127.0.0.2), listen on port 443, and forward to remote IP (1.1.1.1) on port 5201.
   ]

    ```

   To start the `server`:

   ```sh
   ./backhaul -c config.toml
   ```
* **Client Configuration**

   Create a configuration file named `config.toml` for the client:
   ```toml
   [client]  # Behind NAT, firewall-blocked
   remote_addr = "0.0.0.0:3080"  # Server address and port (mandatory unless every [[client.paths]] entry sets its own remote_addr).
   edge_ip = "188.114.96.0"      # Edge IP (IPv4 or IPv6) override for WebSocket-based transports, preserving remote_addr as SNI/Host. (optional, default none)
   iface = ""                    # Outbound Linux device name (SO_BINDTODEVICE, e.g. "mlv-fra", "warp", "eth0") or local IPv4/IPv6 literal. (optional)
   transport = "tcp"             # Protocol to use ("tcp", "tcpmux", "ws", "wss", "wsmux", "wssmux", "udp". mandatory).
   token = "your_token"          # Authentication token for secure communication (optional).
   connection_pool = 8           # Number of pre-established connections.(optional, default: 8).
   aggressive_pool = false       # Enables aggressive connection pool management.(optional, default: false).
   keepalive_period = 75         # Interval in seconds to send keep-alive packets. (optional, default: 75s)
   nodelay = false               # Use TCP_NODELAY (optional, default: false).
   retry_interval = 3            # Retry interval in seconds (optional, default: 3s).
   dial_timeout = 10             # Sets the max wait time for establishing a network connection. (optional, default: 10s)
   mux_version = 1               # SMUX protocol version (1 or 2). Version 2 is recommended for wsmux/wssmux. (optional)
   mux_framesize = 32768         # 32 KB. The maximum size of a frame that can be sent over a connection. (optional)
   mux_recievebuffer = 4194304   # 4 MB. The maximum buffer size for incoming data per connection. (optional)
   mux_streambuffer = 65536      # 64 KB. The maximum buffer size per individual stream within a connection. (optional)
   sniffer = false               # Enable or disable network sniffing for monitoring data. (optional, default false)
   web_port = 2060               # Port number for the web/monitoring interface on all interfaces. (optional, set to 0 to disable).
   # web_addr = "127.0.0.1:2060" # wsmux/wssmux only: Explicit monitoring bind address (takes precedence over web_port).
   sniffer_log ="/root/log.json" # Filename used to store network traffic and usage data logs. (optional, default backhaul.json)
   log_level = "info"            # Log level ("panic", "fatal", "error", "warn", "info", "debug", "trace", optional, default: "info").
   skip_optz = true              # Skip sysctl TCP tuning performed by Backhaul (default: false; recommended true in Docker or host-tuned systems)
   mss = 1360                    # TCP/TCPMux: Maximum Segment Size in bytes; controls max TCP payload size to avoid fragmentation. (default: system-defined)
   so_rcvbuf = 1048576           # TCP/TCPMux: Socket receive buffer size (bytes); larger buffer allows higher throughput on receive side. (default: system-defined)
   so_sndbuf = 4194304           # TCP/TCPMux: Socket send buffer size (bytes); controls send queue size to manage outgoing data flow. (default: system-defined)

   # Optional multi-path entries (wsmux/wssmux only; see WSS Multiplexing Configuration below):
   # [[client.paths]]
   # name = "primary"
   # remote_addr = "example.com:443"
   # edge_ip = "203.0.113.10"
   # iface = "eth0"
   # priority = 1
   # weight = 1
   # connection_pool = 4
   # max_pool = 16
   ```

   To start the `client`:

   ```sh
   ./backhaul -c config.toml
   ```

### Detailed Configuration
#### TCP Configuration
* **Server**:

   ```toml
   [server]
   bind_addr = "0.0.0.0:3080"
   transport = "tcp"
   accept_udp = false 
   token = "your_token"
   keepalive_period = 75  
   nodelay = true 
   heartbeat = 40 
   channel_size = 2048
   sniffer = false 
   web_port = 2060
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   ports = []
   ```
* **Client**:

   ```toml
   [client]
   remote_addr = "0.0.0.0:3080"
   iface = ""                    # Optional: Linux interface name (SO_BINDTODEVICE) or local IPv4/IPv6
   transport = "tcp"
   token = "your_token" 
   connection_pool = 8
   aggressive_pool = false
   keepalive_period = 75
   dial_timeout = 10
   nodelay = true 
   retry_interval = 3
   sniffer = false
   web_port = 2060 
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   ```
* **Details**:

   `remote_addr`: The IPv4, IPv6, or domain address of the server to which the client connects.

   `iface`: Optional outbound binding. On Linux, passing an interface name (e.g., `"warp"`, `"mlv-fra"`, `"eth0"`) binds each socket via `SO_BINDTODEVICE` (fail-closed, unprivileged on Linux >= 5.7, and resilient to IP changes). Passing an IPv4 or IPv6 literal binds the socket's local source address.

   `token`: An authentication token used to securely validate and authenticate the connection between the client and server within the tunnel.

   `channel_size`: The queue size for forwarding packets from server to the client. If the limit is exceeded, packets will be dropped.

   `connection_pool`: Set the number of pre-established connections for better latency.
   
   `nodelay`: Refers to a TCP socket option (TCP_NODELAY) that improve the latency but decrease the bandwidth


#### TCP Multiplexing Configuration
* **Server**:

   ```toml
   [server]
   bind_addr = "0.0.0.0:3080"
   transport = "tcpmux"
   token = "your_token" 
   keepalive_period = 75
   nodelay = true 
   heartbeat = 40 
   channel_size = 2048
   mux_con = 8
   mux_version = 1
   mux_framesize = 32768 
   mux_recievebuffer = 4194304
   mux_streambuffer = 65536 
   sniffer = false 
   web_port = 2060
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   ports = []
   ```
* **Client**:

   ```toml
   [client]
   remote_addr = "0.0.0.0:3080"
   iface = ""
   transport = "tcpmux"
   token = "your_token" 
   connection_pool = 8
   aggressive_pool = false
   keepalive_period = 75
   dial_timeout = 10
   retry_interval = 3
   nodelay = true 
   mux_version = 1
   mux_framesize = 32768 
   mux_recievebuffer = 4194304
   mux_streambuffer = 65536 
   sniffer = false 
   web_port = 2060
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   ```
* **Details**:

   `mux_session`: Number of multiplexed sessions. Increase this if you need to handle more simultaneous sessions over a single connection.
   
   * Refer to TCP configuration for more information.


#### UDP Configuration
* **Server**:

   ```toml
   [server]
   bind_addr = "0.0.0.0:3080"
   transport = "udp"
   token = "your_token"
   heartbeat = 20 
   channel_size = 2048
   sniffer = false 
   web_port = 2060
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   ports = []
   ```
* **Client**:

   ```toml
   [client]
   remote_addr = "0.0.0.0:3080"
   iface = ""
   transport = "udp"
   token = "your_token" 
   connection_pool = 8
   aggressive_pool = false
   retry_interval = 3
   sniffer = false
   web_port = 2060 
   sniffer_log = "/root/backhaul.json"
   log_level = "info"

   ```
   
#### WebSocket Configuration
* **Server**:

   ```toml
   [server]
   bind_addr = "0.0.0.0:8080"
   transport = "ws"
   token = "your_token" 
   channel_size = 2048
   keepalive_period = 75 
   heartbeat = 40
   nodelay = true 
   sniffer = false 
   web_port = 2060
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   ports = []
   ```

* **Client**:

   ```toml
   [client]
   remote_addr = "0.0.0.0:8080"
   edge_ip = ""
   iface = ""
   transport = "ws"
   token = "your_token" 
   connection_pool = 8
   aggressive_pool = false
   keepalive_period = 75 
   dial_timeout = 10
   retry_interval = 3
   nodelay = true 
   sniffer = false 
   web_port = 2060
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   ```

* **Details**:

   * Refer to TCP configuration for more information.

#### Secure WebSocket Configuration
* **Server**:

   ```toml
   [server]
   bind_addr = "0.0.0.0:8443"
   transport = "wss"
   token = "your_token" 
   channel_size = 2048
   keepalive_period = 75 
   nodelay = true 
   tls_cert = "/root/server.crt"      
   tls_key = "/root/server.key"
   sniffer = false 
   web_port = 2060
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   ports = []
   ```

* **Client**:

   ```toml
   [client]
   remote_addr = "0.0.0.0:8443"
   edge_ip = ""
   iface = ""
   transport = "wss"
   token = "your_token" 
   connection_pool = 8
   aggressive_pool = false
   keepalive_period = 75
   dial_timeout = 10
   retry_interval = 3  
   nodelay = true 
   sniffer = false 
   web_port = 2060
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   ```

* **Details**:

   * Refer to the next section for instructions on generating `tls_cert` and `tls_key`.


#### WS Multiplexing Configuration
* **Server**:

   ```toml
   [server]
   bind_addr = "0.0.0.0:3080"
   transport = "wsmux"
   token = "your_token"
   keepalive_period = 30
   nodelay = true
   heartbeat = 15
   heartbeat_timeout = 35        # Must be > heartbeat; triggers fast failover on silent blackholes
   spillover = true              # Spill to lower-priority tiers when primary tier is saturated
   channel_size = 2048
   mux_con = 16
   mux_version = 2
   mux_framesize = 32768
   mux_recievebuffer = 4194304
   mux_streambuffer = 1048576
   sniffer = false
   web_addr = "127.0.0.1:2061"   # Exposes /api/paths and /metrics on loopback
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   skip_optz = true
   ports = [
     "127.0.0.1:26273=127.0.0.1:20321"
   ]
   ```
* **Client** (single-path or multi-path via `[[client.paths]]`):

   ```toml
   [client]
   transport = "wsmux"
   token = "your_token"
   keepalive_period = 30
   dial_timeout = 10
   nodelay = true
   retry_interval = 3
   mux_version = 2
   mux_framesize = 32768
   mux_recievebuffer = 4194304
   mux_streambuffer = 1048576
   sniffer = false
   web_addr = "127.0.0.1:2062"
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   skip_optz = true

   [[client.paths]]
   name = "primary-ip1"
   remote_addr = "example.com:3080"
   edge_ip = "203.0.113.10"
   iface = "eth0"
   priority = 1
   weight = 1
   connection_pool = 4
   max_pool = 16

   [[client.paths]]
   name = "standby-ip2"
   remote_addr = "example.com:3080"
   edge_ip = "203.0.113.11"
   iface = "eth0"
   priority = 2                  # Warm standby destination IP
   weight = 1
   connection_pool = 1
   max_pool = 16
   ```

#### WSS Multiplexing Configuration

`wssmux` supports merging multiple interfaces, destination IPs (IPv4 and IPv6), and SNIs into a single client/server pair with per-SNI TLS certificates and priority-tiered failover:

* **Server** (multi-SNI with optional default fallback cert):

   ```toml
   [server]
   bind_addr = "127.0.0.1:20533"
   transport = "wssmux"
   token = "your_token"
   keepalive_period = 30
   nodelay = true
   heartbeat = 15
   heartbeat_timeout = 35        # Must be > heartbeat
   spillover = true              # Spill over to lower-priority tier when active tier hits mux_con
   channel_size = 8192
   mux_con = 16
   mux_version = 2
   mux_framesize = 32768
   mux_recievebuffer = 4194304
   mux_streambuffer = 1048576
   # Optional default certificate if ClientHello SNI does not match [[server.tls_certs]]:
   # tls_cert = "/etc/backhaul-certs/default/server.crt"
   # tls_key = "/etc/backhaul-certs/default/server.key"
   sniffer = false
   web_addr = "127.0.0.1:2061"
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   skip_optz = true
   ports = [
     "127.0.0.1:26273=127.0.0.1:20321"
   ]

   # Per-SNI certificates (exact hostname or "*.example.com" wildcard).
   [[server.tls_certs]]
   sni = "cp.example.com"
   cert = "/etc/backhaul-certs/cp.example.com/server.crt"
   key = "/etc/backhaul-certs/cp.example.com/server.key"

   [[server.tls_certs]]
   sni = "mail.example.com"
   cert = "/etc/backhaul-certs/mail.example.com/server.crt"
   key = "/etc/backhaul-certs/mail.example.com/server.key"
   ```
* **Client** (multiple interfaces × multiple destination IPs + SNI diversity + warm standby):

   ```toml
   [client]
   transport = "wssmux"
   token = "your_token"
   keepalive_period = 30
   dial_timeout = 10
   nodelay = true
   retry_interval = 3
   mux_version = 2
   mux_framesize = 32768
   mux_recievebuffer = 4194304
   mux_streambuffer = 1048576
   sniffer = false
   web_addr = "127.0.0.1:2062"
   sniffer_log = "/root/backhaul.json"
   log_level = "info"
   skip_optz = true

   # Tier 1 (active-active across two interfaces to primary destination IP)
   [[client.paths]]
   name = "mlv-ip1"
   remote_addr = "cp.example.com:443"
   edge_ip = "203.0.113.10"
   iface = "mlv-fra"
   priority = 1
   weight = 1
   connection_pool = 4
   max_pool = 16

   [[client.paths]]
   name = "direct-ip1"
   remote_addr = "mail.example.com:443"
   edge_ip = "203.0.113.10"
   iface = "eth0"
   priority = 1
   weight = 1
   connection_pool = 4
   max_pool = 16

   # Tier 2 (warm standby to secondary destination IPv4 / IPv6; scales up automatically on failover)
   [[client.paths]]
   name = "mlv-ip2"
   remote_addr = "cp.example.com:443"
   edge_ip = "203.0.113.11"
   iface = "mlv-fra"
   priority = 2
   weight = 1
   connection_pool = 1
   max_pool = 16

   [[client.paths]]
   name = "mlv-ipv6"
   remote_addr = "cp.example.com:443"
   edge_ip = "2001:db8::10"
   iface = "mlv-fra"
   priority = 2
   weight = 1
   connection_pool = 1
   max_pool = 16
   ```

* **How `[[client.paths]]` scheduling works:**
  * **Priority tiers:** Lower `priority` numbers are preferred first (`1` = primary, `2` = warm standby, etc.). Equal-priority healthy paths share traffic active-active using weighted least-loaded selection (`weight`).
  * **Warm standby & failback:** Standby paths maintain `connection_pool` pre-connected sessions so failover on hard disconnect, `heartbeat_timeout`, or data-plane grey failure is immediate. Under load, the server signals `SG_Chan` to scale the path up to `max_pool`. Once higher-priority paths recover, new streams move back immediately and the server drains surplus idle sessions back down to `connection_pool` without dropping active streams.
  * **Grey-failure circuit breaker & synthetic recovery probes:** When a primary path stays control-connected but stalls data flows (e.g. packet loss/throttling behind a local TLS proxy), client `TCP_INFO` eviction/health telemetry over `/channel` and server-side stall-eviction detection demote the path (opening its circuit) and fail traffic over to the next healthy priority tier even when `spillover = false`. While demoted, client replenishment throttles down to 1 probe socket, server session count is capped at `max_pool`, and the server periodically runs bidirectional 64 KB synthetic data probes (verified with post-transfer client `TCP_INFO`) with exponential backoff (`15s → 5m`) so recovery happens without exposing user traffic to a still-broken primary.
  * **Saturation spillover:** When `spillover = true` (default) and every healthy session in Tier 1 reaches `mux_con`, new streams immediately spill over to Tier 2 while Tier 1 scales up. Set `spillover = false` to strictly reserve lower tiers for Tier 1 outages and grey failures.

### Multi-Path Observability (`/api/paths` & `/metrics`)

When `web_addr` (or `web_port`) is configured on `wsmux`/`wssmux`, both server and client expose:

* **`GET /`** — Built-in web dashboard showing system stats, port usage (or `"Sniffer disabled"` when `sniffer = false`), and a live **Tunnel Paths & Session Health** table (expand any path row to inspect per-session `TCP_INFO`, stream counts, stall strikes, and cooldown state; loopback-proxied servers display a clear indicator to check the client for WAN `TCP_INFO`).
* **`GET /api/paths`** — JSON report containing `role`, `active_priority_tier`, and per-path:
  * Connectivity & capacity: `state`, `up`, `control_up`, `active_sessions`, `target_pool`, `active_streams`, `max_streams`, `total_streams`
  * Session health breakdown & counters: `healthy_sessions`, `cooldown_sessions`, `suspect_sessions`, `degraded_sessions`, `stalled_streams`, `stall_evictions`, `tcp_evictions`, plus `dial_errors`, `open_errors`, `heartbeat_errors`
  * Path circuit breaker & client WAN telemetry: `circuit_state` (`healthy`/`open`/`probing`), `circuit_cooldown_ms`, `circuit_trips`, `probes_total`, `probe_failures`, `client_has_health`, `client_healthy_sessions`, `client_degraded_sessions`, `client_tcp_evictions`, `client_throttled`
  * Control heartbeat latency: `has_rtt`, `ewma_rtt_ms`, `last_rtt_ms`, `last_heartbeat_age_ms`
  * Per-path WAN `TCP_INFO` aggregates (Linux, excluding loopback-proxied sockets): `has_tcp_info`, `tcp_loopback_only`, `tcp_cwnd_median`, `tcp_cwnd_min`, `tcp_rtt_ms_median`, `tcp_rtt_ms_max`, `tcp_rto_ms_max`, `tcp_unacked_sum`, `tcp_retrans_sum`, `tcp_total_retrans_sum`, `tcp_lost_sum`, `tcp_max_backoff`
  * Per-session details (`sessions[]`, JSON only): `#id`, `health` (`healthy`/`suspect`/`cooldown`/`degraded`), `active_streams`/`max_streams`, `consecutive_stalls`, `suspect_streams`, `cooldown_remaining_ms`, and per-socket `TCP_INFO` (`cwnd`, `rtt_ms`, `rto_ms`, `unacked`, `retrans`, `total_retrans`, `lost`, `backoff`, `retransmits`, `loopback`)
* **`GET /metrics`** — Low-cardinality Prometheus text exposition (`0.0.4`, no per-session labels), ready to scrape with Prometheus or `vmagent`:
  * `backhaul_active_priority_tier{role}` (`0` if all paths are down; alert on `> 1` for failover)
  * `backhaul_path_up{role,path,priority}` (`1`/`0`) and `backhaul_path_control_up{role,path,priority}`
  * `backhaul_path_sessions{role,path,priority}`, `backhaul_path_healthy_sessions`, `backhaul_path_cooldown_sessions`, `backhaul_path_suspect_sessions`, `backhaul_path_degraded_sessions`
  * `backhaul_path_streams{role,path,priority}`, `backhaul_path_max_streams{role,path,priority}`
  * `backhaul_path_rtt_ms{role,path,priority}` (EWMA), `backhaul_path_last_rtt_ms{role,path,priority}`, `backhaul_path_last_heartbeat_age_ms{role,path,priority}`
  * `backhaul_path_streams_total{role,path,priority}`, `backhaul_path_stalled_streams_total{role,path,priority}`
  * `backhaul_path_evictions_total{role,path,priority,reason}` (`stall`, `tcp_info`) and `backhaul_path_errors_total{role,path,priority,type}` (`dial`, `open`, `heartbeat`)
  * `backhaul_path_circuit_open{role,path,priority}`, `backhaul_path_circuit_trips_total{role,path,priority}`, `backhaul_path_probes_total{role,path,priority,result}` (`ok`, `failed`), and `backhaul_path_client_throttled{role,path,priority}`
  * WAN `TCP_INFO` gauges (emitted only when `has_tcp_info = true`, omitting loopback-only and non-Linux paths): `backhaul_path_tcp_cwnd_median`, `backhaul_path_tcp_cwnd_min`, `backhaul_path_tcp_rtt_ms_median`, `backhaul_path_tcp_rtt_ms_max`, `backhaul_path_tcp_rto_ms_max`, `backhaul_path_tcp_unacked`, `backhaul_path_tcp_retrans`, `backhaul_path_tcp_total_retrans`, `backhaul_path_tcp_lost`, `backhaul_path_tcp_backoff_max`



## Generating a Self-Signed TLS Certificate with OpenSSL

To generate a TLS certificate and key, you can use tools like OpenSSL. Here’s a step-by-step guide on how to create a self-signed certificate and key using OpenSSL:

### Step 1: Install OpenSSL

If you don't already have OpenSSL installed, you can install it using your system's package manager.

- **On Ubuntu/Debian**:
  ```bash
  sudo apt-get install openssl
  ```
### Step 2: Generate a Private Key
To generate a 2048-bit RSA private key, run the following command:
  ```bash
openssl genpkey -algorithm RSA -out server.key -pkeyopt rsa_keygen_bits:2048
  ```
This will create a file named `server.key`, which is your private key.
### Step 3: Generate a Certificate Signing Request (CSR)

Create a Certificate Signing Request (CSR) using the private key. This CSR is used to generate the SSL certificate:
  ```bash
openssl req -new -key server.key -out server.csr
  ```

You will be prompted to enter information for the CSR. For the common name (CN), use the domain name or IP address where your server will be hosted. Example:
```
Country Name (2 letter code) [AU]:US
State or Province Name (full name) [Some-State]:California
Locality Name (eg, city) []:San Francisco
Organization Name (eg, company) [Internet Widgits Pty Ltd]:Your Company Name
Organizational Unit Name (eg, section) []:
Common Name (e.g. server FQDN or YOUR name) []:example.com
Email Address []:
```

### Step 4: Generate a Self-Signed Certificate

Use the CSR and private key to generate a self-signed certificate. Specify the validity period (in days):
  ```bash
openssl x509 -req -in server.csr -signkey server.key -out server.crt -days 365
  ```
This will generate a certificate named `server.crt`, valid for 365 days.
### Recap of the Files Generated:

* `server.key`: Your private key.
* `server.csr`: The certificate signing request (used to generate the certificate).
* `server.crt`: Your self-signed TLS certificate.

## Running with Docker

Prebuilt multi-arch images (`linux/amd64`, `linux/arm64`) are published to `ghcr.io/amirreza2012/backhaul`, or you can build locally with the included [Dockerfile](./Dockerfile) and [docker-compose.yml](./docker-compose.yml).

1. Place your configs in `./config/server.toml` or `./config/client.toml` (and TLS certificates in `./certs/` for `wss`/`wssmux`), with `skip_optz = true` set in the TOML file (in non-privileged Docker containers `/proc/sys` is read-only; apply TCP sysctl tuning on the host instead).
2. Start the server or client profile:

   ```bash
   # Server
   docker compose --profile server up -d

   # Client
   docker compose --profile client up -d
   ```

Notes:
* `docker-compose.yml` mounts the `./config` directory (`/etc/backhaul:ro`) rather than a single file so Backhaul's hot-reload survives atomic edits on the host.
* With `network_mode: host`, client `iface` device binding (`SO_BINDTODEVICE`) works unprivileged on Linux >= 5.7 (on older kernels < 5.7, add `cap_add: [NET_RAW]`).

## Running backhaul as a service

To create a service file for your backhaul project that ensures the service restarts automatically, you can use the following template for a systemd service file. Assuming your project runs a reverse tunnel and the main executable file is located in a certain path, here's a basic example:

1. Create the service file `/etc/systemd/system/backhaul.service`:

```ini
[Unit]
Description=Backhaul Reverse Tunnel Service
After=network.target

[Service]
Type=simple
ExecStart=/root/backhaul -c /root/config.toml
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```
2. After creating the service file, enable and start the service:

```bash
sudo systemctl daemon-reload
sudo systemctl enable backhaul.service
sudo systemctl start backhaul.service
```
3. To verify if the service is running:
```bash
sudo systemctl status backhaul.service
```
4. View the most recent log entries for the backhaul.service unit:
```bash
journalctl -u backhaul.service -e -f
```

## FAQ

**Q: How do I decide which transport protocol to use?**

* `tcp`: Use if you need straightforward TCP connections.
* `tcpmux`: Use if you need to handle multiple sessions over a single connection.
* `ws`: Use if you need to traverse HTTP-based firewalls or proxies.
* `wss`: Use this for secure WebSocket connections that need to traverse HTTP-based firewalls or proxies. It encrypts data for added security, similar to WS but with encryption.


## Benchmark

For in-depth information, please visit the dedicated [Benchmark page](./benchmark/).


## License

This project is licensed under the AGPL-3.0 license. See the LICENSE file for details.

## Donation

Donate TRX (TRC-20) to support our project:
``` wallet
TMVBGzX4qpt12R1qWsJMpT1ttoKH1kus1H
```
Thanks for your support! 

## Stargazers over time
[![Stargazers over time](https://starchart.cc/Musixal/Backhaul.svg?variant=light)](https://starchart.cc/Musixal/Backhaul)

