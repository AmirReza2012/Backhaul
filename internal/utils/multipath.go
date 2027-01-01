package utils

import (
	"bytes"
	"encoding/binary"
	"fmt"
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
	HeaderPathMaxPool        = "X-Path-Max-Pool"
	HeaderSessionID          = "X-Session-Id"
	HeaderHeartbeatTimeoutMs = "X-Heartbeat-Timeout-Ms"
	HeaderPathState          = "X-Path-State"

	// TunnelReadyByte is sent by the wsmux/wssmux client on the raw connection
	// immediately after HTTP 101 Upgrade completes, before either side starts
	// smux framing. This prevents initial server smux frames from coalescing
	// with the 101 response into gorilla/websocket's internal bufio.Reader.
	TunnelReadyByte byte = 0x52 // 'R'

	// ProbeStreamTarget is the reserved smux stream target name used for
	// synthetic bidirectional data-plane recovery probes.
	ProbeStreamTarget = "__backhaul_probe__"

	// ProbeAckByte is sent by the server after receiving all echoed probe bytes
	// so the client samples TCP_INFO after the full transfer crossed the WAN.
	ProbeAckByte byte = 0x06

	// ProbeStatusUnavailable is returned as the 1-byte synthetic probe status
	// when pre-transfer WAN TCP_INFO was available but post-transfer sampling failed.
	ProbeStatusUnavailable byte = 0xff

	// MaxProbePayloadBytes bounds synthetic probe payload size to prevent
	// excessive allocations from corrupt frames.
	MaxProbePayloadBytes = 256 * 1024

	// MaxSessionEvictBatch is the maximum number of session IDs encoded per SG_SessionEvict frame.
	MaxSessionEvictBatch = 256

	// Path state codes carried in SG_PathState frames (server -> client).
	// PathStateHealthy syncs current healthy state (clearing serverDemoted without
	// wiping active local WAN eviction throttling); PathStatePromoted confirms
	// synthetic probe promotion (clearing both server and local throttling).
	PathStateHealthy  byte = 0
	PathStateDemoted  byte = 1
	PathStatePromoted byte = 2

	pathHealthFlagWANInfo   byte = 1 << 0
	pathHealthFlagThrottled byte = 1 << 1
	pathHealthFrameLen           = 18
)

// EvictReason classifies a client-initiated session teardown sent via SG_SessionEvict.
type EvictReason byte

const (
	EvictReasonTCPSevere   EvictReason = 1
	EvictReasonTCPDegraded EvictReason = 2
	EvictReasonClosed      EvictReason = 3
)

// PathHealthSignal carries client-observed WAN TCP health for a single path
// over the /channel control WebSocket so a proxy-fronted server can detect
// WAN degradation immediately.
type PathHealthSignal struct {
	ActiveSessions    uint16
	HealthySessions   uint16
	DegradedSessions  uint16
	RecentEvictions   uint16
	TotalTCPEvictions uint64
	HasWANInfo        bool
	Throttled         bool
}

// EncodePathHealth encodes a PathHealthSignal into a fixed 18-byte SG_PathHealth frame.
func EncodePathHealth(s PathHealthSignal) []byte {
	buf := make([]byte, pathHealthFrameLen)
	buf[0] = SG_PathHealth
	var flags byte
	if s.HasWANInfo {
		flags |= pathHealthFlagWANInfo
	}
	if s.Throttled {
		flags |= pathHealthFlagThrottled
	}
	buf[1] = flags
	binary.BigEndian.PutUint16(buf[2:4], s.ActiveSessions)
	binary.BigEndian.PutUint16(buf[4:6], s.HealthySessions)
	binary.BigEndian.PutUint16(buf[6:8], s.DegradedSessions)
	binary.BigEndian.PutUint16(buf[8:10], s.RecentEvictions)
	binary.BigEndian.PutUint64(buf[10:18], s.TotalTCPEvictions)
	return buf
}

// DecodePathHealth parses a fixed 18-byte SG_PathHealth frame.
func DecodePathHealth(msg []byte) (PathHealthSignal, bool) {
	if len(msg) != pathHealthFrameLen || msg[0] != SG_PathHealth {
		return PathHealthSignal{}, false
	}
	flags := msg[1]
	return PathHealthSignal{
		ActiveSessions:    binary.BigEndian.Uint16(msg[2:4]),
		HealthySessions:   binary.BigEndian.Uint16(msg[4:6]),
		DegradedSessions:  binary.BigEndian.Uint16(msg[6:8]),
		RecentEvictions:   binary.BigEndian.Uint16(msg[8:10]),
		TotalTCPEvictions: binary.BigEndian.Uint64(msg[10:18]),
		HasWANInfo:        flags&pathHealthFlagWANInfo != 0,
		Throttled:         flags&pathHealthFlagThrottled != 0,
	}, true
}

// EncodePathState encodes an authoritative server->client SG_PathState frame.
func EncodePathState(state byte) []byte {
	return []byte{SG_PathState, state}
}

// DecodePathState parses an SG_PathState frame.
func DecodePathState(msg []byte) (state byte, ok bool) {
	if len(msg) != 2 || msg[0] != SG_PathState {
		return 0, false
	}
	switch msg[1] {
	case PathStateHealthy, PathStateDemoted, PathStatePromoted:
		return msg[1], true
	default:
		return 0, false
	}
}

// EncodeSessionEvict encodes a batch of client session IDs evicted or closed
// by the client with a batch sequence number for server acknowledgement.
func EncodeSessionEvict(reason EvictReason, seq uint32, sessionIDs []uint64) []byte {
	n := len(sessionIDs)
	if n > MaxSessionEvictBatch {
		n = MaxSessionEvictBatch
	}
	buf := make([]byte, 8+8*n)
	buf[0] = SG_SessionEvict
	buf[1] = byte(reason)
	binary.BigEndian.PutUint16(buf[2:4], uint16(n))
	binary.BigEndian.PutUint32(buf[4:8], seq)
	for i := 0; i < n; i++ {
		binary.BigEndian.PutUint64(buf[8+8*i:16+8*i], sessionIDs[i])
	}
	return buf
}

// DecodeSessionEvict parses an SG_SessionEvict frame.
func DecodeSessionEvict(msg []byte) (reason EvictReason, seq uint32, sessionIDs []uint64, ok bool) {
	if len(msg) < 8 || msg[0] != SG_SessionEvict {
		return 0, 0, nil, false
	}
	reason = EvictReason(msg[1])
	count := int(binary.BigEndian.Uint16(msg[2:4]))
	seq = binary.BigEndian.Uint32(msg[4:8])
	if count == 0 || count > MaxSessionEvictBatch || len(msg) != 8+8*count {
		return 0, 0, nil, false
	}
	ids := make([]uint64, count)
	for i := 0; i < count; i++ {
		ids[i] = binary.BigEndian.Uint64(msg[8+8*i : 16+8*i])
	}
	return reason, seq, ids, true
}

// EncodeSessionEvictAck encodes a 5-byte server->client acknowledgement for a
// processed SG_SessionEvict batch sequence number.
func EncodeSessionEvictAck(seq uint32) []byte {
	buf := make([]byte, 5)
	buf[0] = SG_SessionEvictAck
	binary.BigEndian.PutUint32(buf[1:5], seq)
	return buf
}

// DecodeSessionEvictAck parses a 5-byte SG_SessionEvictAck frame.
func DecodeSessionEvictAck(msg []byte) (seq uint32, ok bool) {
	if len(msg) != 5 || msg[0] != SG_SessionEvictAck {
		return 0, false
	}
	return binary.BigEndian.Uint32(msg[1:5]), true
}

func makeProbePayload(size int) []byte {
	buf := make([]byte, size)
	for i := range buf {
		buf[i] = byte((i*31 + 17) & 0xff)
	}
	return buf
}

// RunSyntheticProbe executes the server side of a bidirectional synthetic data
// probe over an opened smux stream: sends size bytes while reading size echoed
// bytes back, sends ProbeAckByte once the full echo arrives, and reads the
// client's 1-byte post-transfer TCP health level.
func RunSyntheticProbe(stream net.Conn, size int, timeout time.Duration) (byte, error) {
	if size <= 0 || size > MaxProbePayloadBytes {
		return 0, fmt.Errorf("invalid probe payload size: %d", size)
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if err := stream.SetDeadline(time.Now().Add(timeout)); err != nil {
		return 0, err
	}
	defer func() {
		_ = stream.SetDeadline(time.Time{})
	}()

	payload := makeProbePayload(size)
	writeErrCh := make(chan error, 1)
	go func() {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(size))
		if _, err := stream.Write(hdr[:]); err != nil {
			writeErrCh <- err
			return
		}
		_, err := stream.Write(payload)
		writeErrCh <- err
	}()

	received := make([]byte, size)
	if _, err := io.ReadFull(stream, received); err != nil {
		_ = stream.SetDeadline(time.Now())
		_ = stream.Close()
		<-writeErrCh
		return 0, fmt.Errorf("probe echo read: %w", err)
	}
	if err := <-writeErrCh; err != nil {
		return 0, fmt.Errorf("probe write: %w", err)
	}
	if !bytes.Equal(received, payload) {
		return 0, fmt.Errorf("probe echo payload mismatch")
	}

	if _, err := stream.Write([]byte{ProbeAckByte}); err != nil {
		return 0, fmt.Errorf("probe ack write: %w", err)
	}
	var status [1]byte
	if _, err := io.ReadFull(stream, status[:]); err != nil {
		return 0, fmt.Errorf("probe status read: %w", err)
	}
	return status[0], nil
}

// HandleProbeStream executes the client side of a synthetic data probe:
// reads the requested length, echoes all payload bytes back in streaming chunks,
// waits for ProbeAckByte so kernel TCP_INFO reflects the completed transfer,
// and replies with the 1-byte TCP health classification from reportStatus.
func HandleProbeStream(stream net.Conn, reportStatus func() byte, timeout time.Duration) error {
	defer stream.Close()
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if err := stream.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(stream, hdr[:]); err != nil {
		return fmt.Errorf("probe header read: %w", err)
	}
	size := int(binary.BigEndian.Uint32(hdr[:]))
	if size <= 0 || size > MaxProbePayloadBytes {
		return fmt.Errorf("invalid probe payload size: %d", size)
	}

	buf := make([]byte, 16*1024)
	remaining := size
	for remaining > 0 {
		toRead := len(buf)
		if remaining < toRead {
			toRead = remaining
		}
		n, err := stream.Read(buf[:toRead])
		if n > 0 {
			if _, werr := stream.Write(buf[:n]); werr != nil {
				return fmt.Errorf("probe echo write: %w", werr)
			}
			remaining -= n
		}
		if err != nil {
			return fmt.Errorf("probe payload read: %w", err)
		}
	}

	var ack [1]byte
	if _, err := io.ReadFull(stream, ack[:]); err != nil {
		return fmt.Errorf("probe ack read: %w", err)
	}
	if ack[0] != ProbeAckByte {
		return fmt.Errorf("unexpected probe ack byte: 0x%x", ack[0])
	}

	var status byte
	if reportStatus != nil {
		status = reportStatus()
	}
	if _, err := stream.Write([]byte{status}); err != nil {
		return fmt.Errorf("probe status write: %w", err)
	}
	return nil
}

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

// ForceCloseReset aborts rawConn like ForceClose, additionally attempting
// SO_LINGER(0) on the underlying *net.TCPConn so severely wedged WAN sockets
// send an immediate RST and release kernel resources instead of lingering in
// FIN-WAIT-1 on lossy paths.
func ForceCloseReset(rawConn net.Conn, closer io.Closer) {
	type netConnProvider interface {
		NetConn() net.Conn
	}
	c := rawConn
	for i := 0; i < 8 && c != nil; i++ {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
			break
		}
		p, ok := c.(netConnProvider)
		if !ok {
			break
		}
		next := p.NetConn()
		if next == c {
			break
		}
		c = next
	}
	ForceClose(rawConn, closer)
}
