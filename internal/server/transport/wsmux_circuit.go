package transport

import (
	"time"

	"github.com/musix/backhaul/internal/utils"
)

type pathCircuitState int

const (
	circuitHealthy pathCircuitState = iota
	circuitOpen
	circuitProbing
)

func (s pathCircuitState) String() string {
	switch s {
	case circuitOpen:
		return "open"
	case circuitProbing:
		return "probing"
	default:
		return "healthy"
	}
}

type pathCircuitConfig struct {
	evictionWindow  time.Duration
	baseBackoff     time.Duration
	maxBackoff      time.Duration
	stabilityWindow time.Duration
}

func normalizePathCircuitConfig(cfg pathCircuitConfig) pathCircuitConfig {
	if cfg.evictionWindow <= 0 {
		cfg.evictionWindow = 30 * time.Second
	}
	if cfg.baseBackoff <= 0 {
		cfg.baseBackoff = 15 * time.Second
	}
	if cfg.maxBackoff <= 0 {
		cfg.maxBackoff = 5 * time.Minute
	}
	if cfg.maxBackoff < cfg.baseBackoff {
		cfg.maxBackoff = cfg.baseBackoff
	}
	if cfg.stabilityWindow <= 0 {
		cfg.stabilityWindow = 60 * time.Second
	}
	return cfg
}

type pathCircuitSnapshot struct {
	state           string
	cooldownMs      int64
	trips           uint64
	probesTotal     uint64
	probesSucceeded uint64
	probeFails      uint64
}

// pathCircuit encapsulates path-level grey-failure detection, exponential
// backoff demotion, post-promotion anti-flap stability, and synthetic probe
// scheduling for a single server path. All methods assume the caller holds the
// scheduler mutex.
type pathCircuit struct {
	cfg                     pathCircuitConfig
	state                   pathCircuitState
	evictionTimes           []time.Time
	backoff                 time.Duration
	nextProbeAt             time.Time
	lastPromotedAt          time.Time
	promotedClientEvictions uint64
	probeGen                uint64
	trips                   uint64
	probesSucceeded         uint64
	probeFailures           uint64
}

func newPathCircuit(cfg pathCircuitConfig) pathCircuit {
	return pathCircuit{
		cfg:   normalizePathCircuitConfig(cfg),
		state: circuitHealthy,
	}
}

func (c *pathCircuit) isDemoted() bool {
	return c.state != circuitHealthy
}

func pathStormThreshold(basePool int) int {
	t := (basePool + 1) / 2
	if t < 3 {
		t = 3
	}
	if t > 6 {
		t = 6
	}
	return t
}

func (c *pathCircuit) pruneEvictions(now time.Time) {
	cutoff := now.Add(-c.cfg.evictionWindow)
	kept := c.evictionTimes[:0]
	for _, ts := range c.evictionTimes {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	c.evictionTimes = kept
}

func (c *pathCircuit) trip(now time.Time) {
	if !c.lastPromotedAt.IsZero() && now.Sub(c.lastPromotedAt) < c.cfg.stabilityWindow && c.backoff > 0 {
		c.backoff *= 2
		if c.backoff > c.cfg.maxBackoff {
			c.backoff = c.cfg.maxBackoff
		}
	} else {
		c.backoff = c.cfg.baseBackoff
	}
	c.state = circuitOpen
	c.nextProbeAt = now.Add(c.backoff)
	c.trips++
	c.evictionTimes = nil
}

// recordEviction records a server-side or client-reported session eviction on
// the path and trips the circuit to open if the rolling eviction burst crosses
// the grey-failure threshold.
func (c *pathCircuit) recordEviction(now time.Time, healthySessions, basePool int) bool {
	c.pruneEvictions(now)
	c.evictionTimes = append(c.evictionTimes, now)

	if c.state != circuitHealthy {
		return false
	}
	if (healthySessions == 0 && len(c.evictionTimes) >= 2) || len(c.evictionTimes) >= pathStormThreshold(basePool) {
		c.trip(now)
		return true
	}
	return false
}

// recordClientHealth evaluates a client-reported WAN TCP_INFO summary and trips
// the circuit immediately when the client observes complete WAN degradation or
// an eviction storm across the path. After promotion, bounds recent eviction
// counts to the delta above promotedClientEvictions so a single post-promotion
// eviction or in-flight pre-promotion summary cannot re-trip the circuit.
func (c *pathCircuit) recordClientHealth(now time.Time, h utils.PathHealthSignal, basePool int) bool {
	if c.state != circuitHealthy || !h.HasWANInfo {
		return false
	}
	effectiveRecent := uint64(h.RecentEvictions)
	if !c.lastPromotedAt.IsZero() {
		if h.TotalTCPEvictions <= c.promotedClientEvictions {
			effectiveRecent = 0
		} else if delta := h.TotalTCPEvictions - c.promotedClientEvictions; delta < effectiveRecent {
			effectiveRecent = delta
		}
	}
	throttledFresh := h.Throttled && (c.lastPromotedAt.IsZero() || effectiveRecent > 0)
	allWANUnhealthy := h.HealthySessions == 0 && (h.DegradedSessions > 0 || effectiveRecent >= 2 || throttledFresh)
	evictionStorm := effectiveRecent >= uint64(pathStormThreshold(basePool))
	if allWANUnhealthy || evictionStorm {
		c.trip(now)
		return true
	}
	return false
}

func (c *pathCircuit) shouldStartProbe(now time.Time) bool {
	return c.state == circuitOpen && !now.Before(c.nextProbeAt)
}

func (c *pathCircuit) markProbeStarted() uint64 {
	c.probeGen++
	c.state = circuitProbing
	return c.probeGen
}

func (c *pathCircuit) abortProbe(now time.Time) {
	if c.state != circuitProbing {
		return
	}
	c.probeGen++
	if c.backoff <= 0 {
		c.backoff = c.cfg.baseBackoff
	}
	c.state = circuitOpen
	c.nextProbeAt = now.Add(c.backoff)
}

// recordProbeResult applies a completed synthetic probe result only if gen
// matches the active in-flight probe generation. Returns applied=false for
// stale or aborted probes so they never corrupt circuit state or backoff.
func (c *pathCircuit) recordProbeResult(now time.Time, gen uint64, passed bool, currentClientEvictions uint64) (applied bool, promoted bool, nextBackoff time.Duration) {
	if c.state != circuitProbing || gen != c.probeGen {
		return false, false, 0
	}

	if passed {
		c.probesSucceeded++
		c.state = circuitHealthy
		c.lastPromotedAt = now
		c.promotedClientEvictions = currentClientEvictions
		c.nextProbeAt = time.Time{}
		c.evictionTimes = nil
		return true, true, 0
	}

	c.probeFailures++
	if c.backoff <= 0 {
		c.backoff = c.cfg.baseBackoff
	} else {
		c.backoff *= 2
		if c.backoff > c.cfg.maxBackoff {
			c.backoff = c.cfg.maxBackoff
		}
	}
	c.state = circuitOpen
	c.nextProbeAt = now.Add(c.backoff)
	return true, false, c.backoff
}

// onClientChanged handles a new client process connecting on this path:
// invalidates any in-flight probe and clears process-specific eviction counters,
// while PRESERVING an existing demotion so a client restart while the WAN path
// is still grey-failed cannot bypass synthetic recovery verification.
func (c *pathCircuit) onClientChanged(now time.Time) {
	c.probeGen++
	c.evictionTimes = nil
	c.promotedClientEvictions = 0
	if c.state != circuitHealthy {
		c.state = circuitOpen
		if c.backoff <= 0 || c.backoff > c.cfg.baseBackoff {
			c.backoff = c.cfg.baseBackoff
		}
		c.nextProbeAt = now.Add(c.backoff)
	}
}

func (c *pathCircuit) snapshot(now time.Time) pathCircuitSnapshot {
	var coolMs int64
	if c.state == circuitOpen && c.nextProbeAt.After(now) {
		coolMs = c.nextProbeAt.Sub(now).Milliseconds()
		if coolMs < 1 {
			coolMs = 1
		}
	}
	return pathCircuitSnapshot{
		state:           c.state.String(),
		cooldownMs:      coolMs,
		trips:           c.trips,
		probesTotal:     c.probesSucceeded + c.probeFailures,
		probesSucceeded: c.probesSucceeded,
		probeFails:      c.probeFailures,
	}
}
