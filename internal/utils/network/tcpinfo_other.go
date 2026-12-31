//go:build !linux

package network

import "net"

// ProbeTCPHealth is a no-op on non-Linux platforms (returns Supported=false).
func ProbeTCPHealth(_ net.Conn) TCPHealthInfo {
	return TCPHealthInfo{}
}
