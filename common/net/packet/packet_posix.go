//go:build !windows

package packet

import (
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"

	"github.com/metacubex/mihomo/common/pool"
)

type queuedPacket struct {
	data []byte
	put  func()
	addr net.Addr
}

type enhanceUDPConn struct {
	*net.UDPConn
	rawConn          syscall.RawConn
	pendingMu        sync.Mutex
	pending          [16]queuedPacket
	pendingHead      int
	pendingN         int
	batchUnsupported bool
	batchState       any
	closeOnce        sync.Once
	closeErr         error
}

func (c *enhanceUDPConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.UDPConn.Close()
		c.pendingMu.Lock()
		defer c.pendingMu.Unlock()
		for c.pendingN > 0 {
			packet := c.pending[c.pendingHead]
			c.pending[c.pendingHead] = queuedPacket{}
			c.pendingHead = (c.pendingHead + 1) % len(c.pending)
			c.pendingN--
			if packet.put != nil {
				packet.put()
			}
		}
		c.batchState = nil
	})
	return c.closeErr
}

func (c *enhanceUDPConn) WaitReadFrom() (data []byte, put func(), addr net.Addr, err error) {
	return waitReadFromUDP(c)
}

func (c *enhanceUDPConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	return c.readPacketInto(buffer)
}

func (c *enhanceUDPConn) ReadFromUDP(buffer []byte) (int, *net.UDPAddr, error) {
	return c.readPacketInto(buffer)
}

func (c *enhanceUDPConn) ReadFromUDPAddrPort(buffer []byte) (int, netip.AddrPort, error) {
	n, address, err := c.readPacketInto(buffer)
	if address == nil {
		return n, netip.AddrPort{}, err
	}
	return n, address.AddrPort(), err
}

func (c *enhanceUDPConn) readPacketInto(buffer []byte) (int, *net.UDPAddr, error) {
	data, put, address, err := c.WaitReadFrom()
	if put != nil {
		defer put()
	}
	if err != nil {
		return 0, nil, err
	}
	udpAddress, ok := address.(*net.UDPAddr)
	if !ok {
		return 0, nil, syscall.EAFNOSUPPORT
	}
	return copy(buffer, data), udpAddress, nil
}

func (c *enhanceUDPConn) waitReadFromUnbatched() (data []byte, put func(), addr net.Addr, err error) {
	if c.rawConn == nil {
		c.rawConn, _ = c.UDPConn.SyscallConn()
	}
	var readErr error
	err = c.rawConn.Read(func(fd uintptr) (done bool) {
		readBuf := pool.Get(pool.UDPBufferSize)
		put = func() {
			_ = pool.Put(readBuf)
		}
		var readFrom syscall.Sockaddr
		var readN int
		readN, _, _, readFrom, readErr = syscall.Recvmsg(int(fd), readBuf, nil, 0)
		if readN > 0 {
			data = readBuf[:readN]
		} else {
			put()
			put = nil
			data = nil
		}
		if readErr == syscall.EAGAIN {
			return false
		}
		if readFrom != nil {
			switch from := readFrom.(type) {
			case *syscall.SockaddrInet4:
				ip := from.Addr
				addr = &net.UDPAddr{IP: ip[:], Port: from.Port}
			case *syscall.SockaddrInet6:
				ip := from.Addr
				zone := ""
				if from.ZoneId != 0 {
					zone = strconv.FormatInt(int64(from.ZoneId), 10)
				}
				addr = &net.UDPAddr{IP: ip[:], Port: from.Port, Zone: zone}
			}
		}
		return true
	})
	if err != nil {
		if put != nil {
			put()
			put = nil
			data = nil
		}
		return
	}
	if readErr != nil {
		err = readErr
	}
	return
}
