package utils

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	HeaderClientID           = "X-Client-Id"
	HeaderPathName           = "X-Path-Name"
	HeaderPathPriority       = "X-Path-Priority"
	HeaderPathWeight         = "X-Path-Weight"
	HeaderPathEpoch          = "X-Path-Epoch"
	HeaderPathBasePool       = "X-Path-Base-Pool"
	HeaderHeartbeatTimeoutMs = "X-Heartbeat-Timeout-Ms"

	// TunnelReadyByte is sent by the wsmux/wssmux client on the raw connection
	// immediately after HTTP 101 Upgrade completes, before either side starts
	// smux framing. This prevents initial server smux frames from coalescing
	// with the 101 response into gorilla/websocket's internal bufio.Reader.
	TunnelReadyByte byte = 0x52 // 'R'
)

// EncodeHeartbeat creates a 9-byte binary heartbeat payload carrying a
// nanosecond send timestamp so the server can measure per-path RTT on echo.
func EncodeHeartbeat(sentUnixNano int64) []byte {
	buf := make([]byte, 9)
	buf[0] = SG_HB
	binary.BigEndian.PutUint64(buf[1:], uint64(sentUnixNano))
	return buf
}

// DecodeHeartbeat parses either a 9-byte timestamped heartbeat frame or a
// legacy 1-byte SG_HB frame.
func DecodeHeartbeat(msg []byte) (sentUnixNano int64, ok bool) {
	if len(msg) == 0 || msg[0] != SG_HB {
		return 0, false
	}
	if len(msg) == 9 {
		return int64(binary.BigEndian.Uint64(msg[1:])), true
	}
	if len(msg) == 1 {
		return 0, true
	}
	return 0, false
}

// ParsePositiveIntHeader reads a positive integer header value, returning fallback on error.
func ParsePositiveIntHeader(h http.Header, key string, fallback int) int {
	raw := strings.TrimSpace(h.Get(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}

// ParseUint64Header reads a positive uint64 header value, returning fallback on error.
func ParseUint64Header(h http.Header, key string, fallback uint64) uint64 {
	raw := strings.TrimSpace(h.Get(key))
	if raw == "" {
		return fallback
	}
	v, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || v == 0 {
		return fallback
	}
	return v
}

// ForceClose aborts any blocked Read/Write on rawConn (including a *tls.Conn
// stuck holding out.Lock() on a blackholed TCP send buffer) via SetDeadline
// before closing the higher-level closer and underlying connection.
func ForceClose(rawConn net.Conn, closer io.Closer) {
	if rawConn != nil {
		_ = rawConn.SetDeadline(time.Now())
	}
	if closer != nil {
		_ = closer.Close()
	}
	if rawConn != nil {
		_ = rawConn.Close()
	}
}
