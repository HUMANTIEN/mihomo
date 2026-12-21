//go:build linux || android

package packet

import (
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"syscall"
	"unsafe"

	"github.com/metacubex/mihomo/common/pool"

	"golang.org/x/sys/unix"
)

// This read batching path is adapted from github.com/sagernet/sing v0.9.7-0.20261219001901-c2d2d0790875
// common/bufio/packet_batch_mmsg.go and packet_batch_read.go, licensed GPL-3.0-or-later.
// It uses Mihomo's existing UDP buffer pool and net.PacketConn-facing WaitReadFrom contract.
const udpReadBatchSize = 4

type udpMmsg struct {
	header unix.Msghdr
	length uint32
}

type udpReadBatchState struct {
	buffers   [udpReadBatchSize][]byte
	names     [udpReadBatchSize]unix.RawSockaddrAny
	iovecs    [udpReadBatchSize]unix.Iovec
	messages  [udpReadBatchSize]udpMmsg
	readBatch func(int, []udpMmsg, int) (int, syscall.Errno)
}

func waitReadFromUDP(c *enhanceUDPConn) (data []byte, put func(), addr net.Addr, err error) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	if c.pendingN != 0 {
		return c.takePending()
	}
	if c.batchUnsupported {
		return c.waitReadFromUnbatched()
	}
	if c.rawConn == nil {
		c.rawConn, err = c.UDPConn.SyscallConn()
		if err != nil {
			return nil, nil, nil, err
		}
	}

	state, ok := c.batchState.(*udpReadBatchState)
	if !ok {
		state = &udpReadBatchState{readBatch: recvmmsg}
		c.batchState = state
	}
	var readN int
	var readErr syscall.Errno
	defer func() {
		releasePacketBuffers(state.buffers[:])
		for index := range state.iovecs {
			state.iovecs[index].Base = nil
		}
	}()
	for index := range state.buffers {
		state.buffers[index] = pool.Get(pool.UDPBufferSize)
		state.iovecs[index].Base = &state.buffers[index][0]
		state.iovecs[index].SetLen(len(state.buffers[index]))
		state.messages[index] = udpMmsg{}
		state.names[index] = unix.RawSockaddrAny{}
		state.messages[index].header.Name = (*byte)(unsafe.Pointer(&state.names[index]))
		state.messages[index].header.Namelen = unix.SizeofSockaddrAny
		state.messages[index].header.Iov = &state.iovecs[index]
		state.messages[index].header.SetIovlen(1)
	}

	err = c.rawConn.Read(func(fd uintptr) (done bool) {
		for {
			count, errno := state.readBatch(int(fd), state.messages[:], unix.MSG_WAITFORONE)
			if errno == syscall.EINTR {
				continue
			}
			if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
				return false
			}
			if errno != 0 {
				readErr = errno
				return true
			}
			readN = count
			return true
		}
	})
	if err != nil {
		return nil, nil, nil, err
	}
	if readErr == syscall.ENOSYS || readErr == syscall.EPERM {
		c.batchUnsupported = true
		return c.waitReadFromUnbatched()
	}
	if readErr != 0 {
		return nil, nil, nil, os.NewSyscallError("recvmmsg", readErr)
	}
	if readN == 0 {
		return nil, nil, nil, syscall.EIO
	}

	for index := range readN {
		buffer := state.buffers[index]
		length := int(state.messages[index].length)
		if length == 0 {
			_ = pool.Put(buffer)
			state.buffers[index] = nil
			c.pending[index] = queuedPacket{addr: udpAddrFromRawSockaddr(&state.names[index])}
			continue
		}
		c.pending[index] = queuedPacket{
			data: buffer[:length],
			put:  func() { _ = pool.Put(buffer) },
			addr: udpAddrFromRawSockaddr(&state.names[index]),
		}
		state.buffers[index] = nil
	}
	c.pendingHead = 0
	c.pendingN = readN
	return c.takePending()
}

func (c *enhanceUDPConn) takePending() (data []byte, put func(), addr net.Addr, err error) {
	packet := c.pending[c.pendingHead]
	c.pending[c.pendingHead] = queuedPacket{}
	c.pendingHead = (c.pendingHead + 1) % len(c.pending)
	c.pendingN--
	return packet.data, packet.put, packet.addr, nil
}

func releasePacketBuffers(buffers [][]byte) {
	for index, buffer := range buffers {
		if buffer != nil {
			_ = pool.Put(buffer)
			buffers[index] = nil
		}
	}
}

func recvmmsg(fd int, messages []udpMmsg, flags int) (int, syscall.Errno) {
	count, _, errno := unix.Syscall6(
		unix.SYS_RECVMMSG,
		uintptr(fd),
		uintptr(unsafe.Pointer(&messages[0])),
		uintptr(len(messages)),
		uintptr(flags),
		0,
		0,
	)
	if errno != 0 {
		return 0, errno
	}
	return int(count), 0
}

func udpAddrFromRawSockaddr(address *unix.RawSockaddrAny) net.Addr {
	switch address.Addr.Family {
	case unix.AF_INET:
		sockaddr := (*unix.RawSockaddrInet4)(unsafe.Pointer(address))
		ip := make(net.IP, net.IPv4len)
		copy(ip, sockaddr.Addr[:])
		return &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sockaddr.Port))[:]))}
	case unix.AF_INET6:
		sockaddr := (*unix.RawSockaddrInet6)(unsafe.Pointer(address))
		ip := make(net.IP, net.IPv6len)
		copy(ip, sockaddr.Addr[:])
		zone := ""
		if sockaddr.Scope_id != 0 {
			zone = strconv.FormatUint(uint64(sockaddr.Scope_id), 10)
		}
		return &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&sockaddr.Port))[:])), Zone: zone}
	default:
		return nil
	}
}
