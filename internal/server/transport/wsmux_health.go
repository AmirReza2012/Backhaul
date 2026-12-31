package transport

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	streamCloseUnknown int32 = 0
	streamCloseByLocal int32 = 1
	streamCloseByPeer  int32 = 2
)

// streamHealthObserver passively observes a single forwarded stream's local and
// remote reads to detect silent 0-byte blackholes without altering the wire protocol.
type streamHealthObserver struct {
	sess           *trackedSession
	stallThreshold time.Duration

	gotLocalData  atomic.Bool
	gotRemoteData atomic.Bool
	firstClose    atomic.Int32

	mu               sync.Mutex
	firstLocalDataNs int64
	suspectTimer     *time.Timer
	markedSuspect    bool
	closed           bool
}

func newStreamHealthObserver(sess *trackedSession, stallThreshold time.Duration) *streamHealthObserver {
	return &streamHealthObserver{
		sess:           sess,
		stallThreshold: stallThreshold,
	}
}

func (obs *streamHealthObserver) wrapLocal(c net.Conn) net.Conn {
	return &localConnObserver{Conn: c, obs: obs}
}

func (obs *streamHealthObserver) wrapRemote(c net.Conn) net.Conn {
	return &remoteStreamObserver{Conn: c, obs: obs}
}

func (obs *streamHealthObserver) recordClose(who int32) {
	obs.firstClose.CompareAndSwap(streamCloseUnknown, who)
}

func (obs *streamHealthObserver) onFirstLocalData() {
	obs.mu.Lock()
	defer obs.mu.Unlock()

	if obs.gotLocalData.Load() {
		return
	}
	obs.firstLocalDataNs = time.Now().UnixNano()
	obs.gotLocalData.Store(true)

	if obs.closed || obs.gotRemoteData.Load() || obs.stallThreshold <= 0 {
		return
	}
	obs.suspectTimer = time.AfterFunc(obs.stallThreshold, obs.markSuspect)
}

func (obs *streamHealthObserver) markSuspect() {
	obs.mu.Lock()
	defer obs.mu.Unlock()

	if obs.closed || obs.gotRemoteData.Load() || obs.markedSuspect {
		return
	}
	// If another stream on this session already received remote bytes since our
	// caller sent data, the underlying tunnel socket is alive; do not penalize.
	if obs.sess.lastProgressNs.Load() >= obs.firstLocalDataNs {
		return
	}
	obs.markedSuspect = true
	obs.sess.markSuspect(time.Now().UnixNano())
}

func (obs *streamHealthObserver) onFirstRemoteData() {
	obs.mu.Lock()
	if !obs.gotRemoteData.Load() {
		obs.gotRemoteData.Store(true)
		if obs.suspectTimer != nil {
			obs.suspectTimer.Stop()
			obs.suspectTimer = nil
		}
		if obs.markedSuspect {
			obs.markedSuspect = false
			obs.sess.suspectStreams.Add(-1)
		}
	}
	obs.mu.Unlock()

	obs.sess.recordRemoteProgress(time.Now().UnixNano())
}

// evaluate stops the suspect timer, prevents future suspect marking, and reports
// whether this stream experienced a tunnel blackhole stall. The caller should
// call clearSuspect() after recording any resulting stall cooldown/eviction so
// there is no gap where a stalled session briefly appears unpenalized.
func (obs *streamHealthObserver) evaluate(ctxErr error) (stalled bool, waited time.Duration, firstLocalNs int64) {
	obs.mu.Lock()
	obs.closed = true
	if obs.suspectTimer != nil {
		obs.suspectTimer.Stop()
		obs.suspectTimer = nil
	}
	gotLocal := obs.gotLocalData.Load()
	gotRemote := obs.gotRemoteData.Load()
	firstLocalNs = obs.firstLocalDataNs
	obs.mu.Unlock()

	if ctxErr != nil || !gotLocal || gotRemote || obs.stallThreshold <= 0 {
		return false, 0, firstLocalNs
	}
	if obs.firstClose.Load() != streamCloseByLocal {
		return false, 0, firstLocalNs
	}
	waited = time.Duration(time.Now().UnixNano() - firstLocalNs)
	if waited < obs.stallThreshold {
		return false, waited, firstLocalNs
	}
	// If another stream on this same session received remote bytes after our
	// caller sent its request, the tunnel socket itself is alive and forwarding;
	// the hang belongs to the remote target service, not this session.
	if obs.sess.lastProgressNs.Load() >= firstLocalNs {
		return false, waited, firstLocalNs
	}
	return true, waited, firstLocalNs
}

// clearSuspect decrements the session's in-flight suspect counter if this
// observer previously incremented it. Safe to call multiple times.
func (obs *streamHealthObserver) clearSuspect() {
	obs.mu.Lock()
	if obs.suspectTimer != nil {
		obs.suspectTimer.Stop()
		obs.suspectTimer = nil
	}
	obs.closed = true
	wasSuspect := obs.markedSuspect
	obs.markedSuspect = false
	obs.mu.Unlock()

	if wasSuspect {
		obs.sess.suspectStreams.Add(-1)
	}
}

type localConnObserver struct {
	net.Conn
	obs *streamHealthObserver
}

func (c *localConnObserver) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.obs.gotLocalData.Load() {
		c.obs.onFirstLocalData()
	}
	if err != nil {
		c.obs.recordClose(streamCloseByLocal)
	}
	return n, err
}

type remoteStreamObserver struct {
	net.Conn
	obs *streamHealthObserver
}

func (c *remoteStreamObserver) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if !c.obs.gotRemoteData.Load() {
			c.obs.onFirstRemoteData()
		} else {
			c.obs.sess.recordRemoteProgress(time.Now().UnixNano())
		}
	}
	if err != nil {
		c.obs.recordClose(streamCloseByPeer)
	}
	return n, err
}
