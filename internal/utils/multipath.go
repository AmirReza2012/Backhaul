package utils

import (
	"encoding/binary"
	"net/http"
	"strconv"
	"strings"
)

const (
	HeaderClientID           = "X-Client-Id"
	HeaderPathName           = "X-Path-Name"
	HeaderPathPriority       = "X-Path-Priority"
	HeaderPathWeight         = "X-Path-Weight"
	HeaderHeartbeatTimeoutMs = "X-Heartbeat-Timeout-Ms"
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
