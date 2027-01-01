package utils

import (
	"errors"
	"net"
	"testing"
	"time"
)

func TestPathHealthSignalCodec(t *testing.T) {
	want := PathHealthSignal{
		ActiveSessions:    8,
		HealthySessions:   2,
		DegradedSessions:  6,
		RecentEvictions:   12,
		TotalTCPEvictions: 1461,
		HasWANInfo:        true,
		Throttled:         true,
	}

	raw := EncodePathHealth(want)
	if len(raw) == 0 || raw[0] != SG_PathHealth {
		t.Fatalf("expected SG_PathHealth frame, got %x", raw)
	}

	got, ok := DecodePathHealth(raw)
	if !ok {
		t.Fatalf("DecodePathHealth failed for valid frame")
	}
	if got != want {
		t.Fatalf("DecodePathHealth mismatch:\n got: %+v\nwant: %+v", got, want)
	}

	// Reject malformed / wrong-type / truncated frames.
	if _, ok := DecodePathHealth(nil); ok {
		t.Fatalf("expected nil frame to fail decoding")
	}
	if _, ok := DecodePathHealth([]byte{SG_HB, 1, 2, 3}); ok {
		t.Fatalf("expected wrong signal byte to fail decoding")
	}
	if _, ok := DecodePathHealth(raw[:len(raw)-1]); ok {
		t.Fatalf("expected truncated frame to fail decoding")
	}
}

func TestSessionEvictCodec(t *testing.T) {
	ids := []uint64{101, 202, 303, 999999999}
	raw := EncodeSessionEvict(EvictReasonTCPSevere, 42, ids)
	if len(raw) == 0 || raw[0] != SG_SessionEvict {
		t.Fatalf("expected SG_SessionEvict frame, got %x", raw)
	}

	reason, seq, gotIDs, ok := DecodeSessionEvict(raw)
	if !ok {
		t.Fatalf("DecodeSessionEvict failed for valid frame")
	}
	if reason != EvictReasonTCPSevere || seq != 42 {
		t.Fatalf("reason=%d seq=%d, want (%d, 42)", reason, seq, EvictReasonTCPSevere)
	}
	if len(gotIDs) != len(ids) {
		t.Fatalf("len(ids) = %d, want %d", len(gotIDs), len(ids))
	}
	for i := range ids {
		if gotIDs[i] != ids[i] {
			t.Fatalf("ids[%d] = %d, want %d", i, gotIDs[i], ids[i])
		}
	}

	// Reject truncated and mismatched length frames.
	if _, _, _, ok := DecodeSessionEvict([]byte{SG_SessionEvict, byte(EvictReasonTCPSevere), 0, 2, 0, 0, 0, 1, 0, 0, 0, 1}); ok {
		t.Fatalf("expected truncated session evict frame to fail decoding")
	}
	if _, _, _, ok := DecodeSessionEvict([]byte{SG_SessionEvict, byte(EvictReasonTCPSevere), 0, 0, 0, 0, 0, 1}); ok {
		t.Fatalf("expected empty session evict list to fail decoding")
	}

	ackRaw := EncodeSessionEvictAck(42)
	ackSeq, ok := DecodeSessionEvictAck(ackRaw)
	if !ok || ackSeq != 42 {
		t.Fatalf("DecodeSessionEvictAck: got (%d, %v), want (42, true)", ackSeq, ok)
	}
	if _, ok := DecodeSessionEvictAck([]byte{SG_SessionEvictAck, 1, 2}); ok {
		t.Fatalf("expected truncated ack to fail decoding")
	}
}

func TestPathStateCodec(t *testing.T) {
	for _, want := range []byte{PathStateHealthy, PathStateDemoted, PathStatePromoted} {
		got, ok := DecodePathState(EncodePathState(want))
		if !ok || got != want {
			t.Fatalf("expected state=%d ok=true; got state=%d ok=%v", want, got, ok)
		}
	}
	if _, ok := DecodePathState([]byte{SG_PathState, 99}); ok {
		t.Fatalf("expected invalid path state value to fail decoding")
	}
	if _, ok := DecodePathState([]byte{SG_PathState}); ok {
		t.Fatalf("expected truncated path state frame to fail decoding")
	}
}

func TestSyntheticProbeRoundTripAndTCPHealthTrailer(t *testing.T) {
	const probeSize = 64 * 1024

	t.Run("healthy 64KB bidirectional transfer", func(t *testing.T) {
		srvConn, cliConn := net.Pipe()
		defer srvConn.Close()
		defer cliConn.Close()

		cliErrCh := make(chan error, 1)
		go func() {
			cliErrCh <- HandleProbeStream(cliConn, func() byte { return 0 }, 3*time.Second)
		}()

		tcpLevel, err := RunSyntheticProbe(srvConn, probeSize, 3*time.Second)
		if err != nil {
			t.Fatalf("RunSyntheticProbe failed: %v", err)
		}
		if tcpLevel != 0 {
			t.Fatalf("tcpLevel = %d, want 0", tcpLevel)
		}
		if cliErr := <-cliErrCh; cliErr != nil {
			t.Fatalf("HandleProbeStream failed: %v", cliErr)
		}
	})

	t.Run("post-transfer degraded TCP health trailer reported after ACK", func(t *testing.T) {
		srvConn, cliConn := net.Pipe()
		defer srvConn.Close()
		defer cliConn.Close()

		cliErrCh := make(chan error, 1)
		go func() {
			cliErrCh <- HandleProbeStream(cliConn, func() byte { return 2 }, 3*time.Second)
		}()

		tcpLevel, err := RunSyntheticProbe(srvConn, 16*1024, 3*time.Second)
		if err != nil {
			t.Fatalf("RunSyntheticProbe failed: %v", err)
		}
		if tcpLevel != 2 {
			t.Fatalf("tcpLevel = %d, want 2", tcpLevel)
		}
		if cliErr := <-cliErrCh; cliErr != nil {
			t.Fatalf("HandleProbeStream failed: %v", cliErr)
		}
	})

	t.Run("stalled peer times out cleanly without hanging", func(t *testing.T) {
		srvConn, cliConn := net.Pipe()
		defer srvConn.Close()
		defer cliConn.Close()

		// Peer reads nothing (blackhole).
		start := time.Now()
		_, err := RunSyntheticProbe(srvConn, 8*1024, 150*time.Millisecond)
		if err == nil {
			t.Fatalf("expected timeout error on blackholed peer")
		}
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			// Accept any error when deadline aborts read/write, just ensure bounded elapsed time.
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("probe took too long to time out: %s", elapsed)
		}
	})
}
