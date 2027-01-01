package transport

import (
	"sync"
	"time"
)

// evictionThrottle bounds client session replenishment during WAN TCP_INFO
// eviction storms (where handshakes keep succeeding while data flows collapse)
// and while the server has explicitly demoted the path, without coupling to
// handshake dial backoff.
type evictionThrottle struct {
	mu          sync.Mutex
	window      time.Duration
	baseBackoff time.Duration
	maxBackoff  time.Duration

	evictTimes         []time.Time
	throttled          bool
	serverDemoted      bool
	backoff            time.Duration
	nextDialAt         time.Time
	lastEvictAt        time.Time
	streamsAtLastEvict uint64
}

func newEvictionThrottle(window, baseBackoff, maxBackoff time.Duration) evictionThrottle {
	if window <= 0 {
		window = 30 * time.Second
	}
	if baseBackoff <= 0 {
		baseBackoff = 2 * time.Second
	}
	if maxBackoff <= 0 {
		maxBackoff = 15 * time.Second
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}
	return evictionThrottle{
		window:      window,
		baseBackoff: baseBackoff,
		maxBackoff:  maxBackoff,
	}
}

func clientStormThreshold(basePool int) int {
	t := (basePool + 1) / 2
	if t < 3 {
		t = 3
	}
	if t > 6 {
		t = 6
	}
	return t
}

func (t *evictionThrottle) pruneLocked(now time.Time) {
	cutoff := now.Add(-t.window)
	kept := t.evictTimes[:0]
	for _, ts := range t.evictTimes {
		if !ts.Before(cutoff) {
			kept = append(kept, ts)
		}
	}
	t.evictTimes = kept
}

func (t *evictionThrottle) recordEvictions(now time.Time, count, healthyRemaining, basePool int, progressedStreams uint64) int {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.pruneLocked(now)
	for i := 0; i < count; i++ {
		t.evictTimes = append(t.evictTimes, now)
	}
	if count > 0 {
		t.lastEvictAt = now
		t.streamsAtLastEvict = progressedStreams
		if healthyRemaining == 0 || len(t.evictTimes) >= clientStormThreshold(basePool) {
			t.throttled = true
			if t.backoff <= 0 {
				t.backoff = t.baseBackoff
			} else {
				t.backoff *= 2
				if t.backoff > t.maxBackoff {
					t.backoff = t.maxBackoff
				}
			}
			t.nextDialAt = now.Add(t.backoff)
		}
	}
	return len(t.evictTimes)
}

// maybeRecoverWithTraffic clears local eviction throttling without a server
// confirmation ONLY when real payload-forwarding streams progressed since the
// last eviction with healthy sessions and no further evictions for the full
// window (e.g. single-path fallback recovery). It never overrides an active
// serverDemoted state.
func (t *evictionThrottle) maybeRecoverWithTraffic(now time.Time, healthySessions int, progressedStreams uint64) (int, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.pruneLocked(now)
	recovered := false
	if t.throttled && !t.serverDemoted && healthySessions > 0 && progressedStreams > t.streamsAtLastEvict && !t.lastEvictAt.IsZero() && now.Sub(t.lastEvictAt) >= t.window {
		t.throttled = false
		t.backoff = 0
		t.nextDialAt = time.Time{}
		t.evictTimes = nil
		recovered = true
	}
	return len(t.evictTimes), recovered
}

func (t *evictionThrottle) markServerDemoted() {
	t.mu.Lock()
	t.serverDemoted = true
	t.mu.Unlock()
}

// clearServerDemoted reconciles connect-time healthy server state: always clears
// serverDemoted, and also clears stale local throttling if no recent evictions
// remain in the rolling window (e.g. a dropped promotion frame before reconnect),
// while preserving active local WAN eviction-storm throttling.
func (t *evictionThrottle) clearServerDemoted(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	was := t.throttled || t.serverDemoted
	t.serverDemoted = false
	t.pruneLocked(now)
	if t.throttled && len(t.evictTimes) == 0 {
		t.throttled = false
		t.backoff = 0
		t.nextDialAt = time.Time{}
	}
	return was && !t.throttled
}

func (t *evictionThrottle) recentCount(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	return len(t.evictTimes)
}

func (t *evictionThrottle) recoverOnHealthyProbe() {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.throttled = false
	t.serverDemoted = false
	t.backoff = 0
	t.nextDialAt = time.Time{}
	t.evictTimes = nil
}

func (t *evictionThrottle) canDial(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.throttled {
		return true
	}
	return !now.Before(t.nextDialAt)
}

func (t *evictionThrottle) isThrottled() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.throttled || t.serverDemoted
}

func (t *evictionThrottle) effectivePool(basePool int) int {
	if basePool < 1 {
		basePool = 1
	}
	t.mu.Lock()
	throttled := t.throttled || t.serverDemoted
	t.mu.Unlock()
	if throttled {
		return 1
	}
	return basePool
}
