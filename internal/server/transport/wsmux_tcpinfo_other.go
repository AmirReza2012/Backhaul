//go:build !linux

package transport

import "net"

func probeTCPHealth(_ net.Conn) tcpHealthInfo {
	return tcpHealthInfo{}
}
