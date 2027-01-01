package utils

const (
	SG_HB              byte = iota // for heartbeat
	SG_Chan                        // for channel, req a new conn
	SG_Ping                        // for ping
	SG_Closed                      // for closed channel
	SG_TCP                         // TCP Transport ID
	SG_UDP                         // TCP Transport ID
	SG_RTT                         // For RTT measurment
	SG_PathHealth                  // client -> server WAN path health summary
	SG_SessionEvict                // client -> server immediate session eviction/close notification
	SG_PathState                   // server -> client authoritative path circuit state (healthy/demoted/promoted)
	SG_SessionEvictAck             // server -> client acknowledgement of SG_SessionEvict batch sequence
)
