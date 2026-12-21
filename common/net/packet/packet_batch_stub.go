//go:build !linux && !android && !windows

package packet

import "net"

func waitReadFromUDP(c *enhanceUDPConn) ([]byte, func(), net.Addr, error) {
	return c.waitReadFromUnbatched()
}
