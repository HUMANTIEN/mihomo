//go:build linux || android

package packet

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestEnhanceUDPConnWaitReadFromBatchesQueuedDatagrams(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	sender, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	want := [][]byte{
		[]byte("first"),
		[]byte("second"),
		[]byte("third"),
		[]byte("fourth"),
		[]byte("fifth"),
		[]byte("sixth"),
		[]byte("seventh"),
		[]byte("eighth"),
		[]byte("ninth"),
		[]byte("tenth"),
	}
	for _, payload := range want {
		if _, err = sender.Write(payload); err != nil {
			t.Fatal(err)
		}
	}

	conn := NewEnhancePacketConn(listener).(*enhanceUDPConn)
	first, put, addr, err := conn.WaitReadFrom()
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(want[0]) || addr == nil || put == nil {
		t.Fatalf("first batch packet = (%q, addr=%v, put=%t), want %q and a source address", first, addr, put != nil, want[0])
	}
	put()
	if conn.pendingN < udpReadBatchSize-1 {
		t.Fatalf("first read left %d queued packets, want at least %d", conn.pendingN, udpReadBatchSize-1)
	}

	buffer := make([]byte, 16)
	n, readAddr, err := conn.ReadFrom(buffer)
	if err != nil {
		t.Fatal(err)
	}
	if string(buffer[:n]) != string(want[1]) || readAddr == nil {
		t.Fatalf("ordinary ReadFrom returned (%q, %v), want %q and a source address", buffer[:n], readAddr, want[1])
	}

	for index := range len(want) - 2 {
		data, put, _, err := conn.WaitReadFrom()
		if err != nil {
			t.Fatalf("read packet %d: %v", index+2, err)
		}
		if string(data) != string(want[index+2]) || put == nil {
			t.Fatalf("packet %d = (%q, put=%t), want %q and a release function", index+2, data, put != nil, want[index+2])
		}
		put()
	}
}

func TestEnhanceUDPConnCloseReleasesPrefetchedDatagrams(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	sender, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	for _, payload := range [][]byte{[]byte("first"), []byte("second")} {
		if _, err = sender.Write(payload); err != nil {
			t.Fatal(err)
		}
	}

	conn := NewEnhancePacketConn(listener).(*enhanceUDPConn)
	_, put, _, err := conn.WaitReadFrom()
	if err != nil {
		t.Fatal(err)
	}
	if put != nil {
		put()
	}
	if conn.pendingN == 0 {
		t.Fatal("first read did not prefetch the second datagram")
	}
	firstCloseErr := conn.Close()
	if closeErr := conn.Close(); closeErr != firstCloseErr {
		t.Fatalf("second close error = %v, want first close error %v", closeErr, firstCloseErr)
	}
	if conn.pendingN != 0 {
		t.Fatalf("close left %d prefetched datagrams retained", conn.pendingN)
	}
}

func TestEnhanceUDPConnFallsBackWhenBatchSyscallIsUnavailable(t *testing.T) {
	for _, unsupportedErrno := range []syscall.Errno{syscall.ENOSYS, syscall.EPERM} {
		t.Run(unsupportedErrno.Error(), func(t *testing.T) {
			listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()

			sender, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer sender.Close()
			for _, payload := range [][]byte{[]byte("first"), []byte("second")} {
				if _, err := sender.Write(payload); err != nil {
					t.Fatal(err)
				}
			}

			conn := NewEnhancePacketConn(listener).(*enhanceUDPConn)
			batchCalls := 0
			conn.batchState = &udpReadBatchState{
				readBatch: func(int, []udpMmsg, int) (int, syscall.Errno) {
					batchCalls++
					return 0, unsupportedErrno
				},
			}
			for _, expected := range []string{"first", "second"} {
				data, put, _, err := conn.WaitReadFrom()
				if err != nil {
					t.Fatal(err)
				}
				if string(data) != expected {
					t.Fatalf("fallback packet = %q, want %q", data, expected)
				}
				if put != nil {
					put()
				}
			}
			if batchCalls != 1 {
				t.Fatalf("batch syscall called %d times after unsupported result, want once", batchCalls)
			}
		})
	}
}

func TestEnhanceUDPConnCloseUnblocksRead(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	conn := NewEnhancePacketConn(listener)
	readResult := make(chan error, 1)
	go func() {
		_, put, _, readErr := conn.WaitReadFrom()
		if put != nil {
			put()
		}
		readResult <- readErr
	}()

	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readResult:
		if err == nil {
			t.Fatal("read after close succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("close did not unblock the pending read")
	}
}

func TestEnhanceUDPConnWaitReadFromIPv6MultipleSenders(t *testing.T) {
	listener, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer listener.Close()

	firstSender, err := net.DialUDP("udp6", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer firstSender.Close()
	secondSender, err := net.DialUDP("udp6", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer secondSender.Close()
	if _, err = firstSender.Write([]byte("first")); err != nil {
		t.Fatal(err)
	}
	if _, err = secondSender.Write([]byte("second")); err != nil {
		t.Fatal(err)
	}

	conn := NewEnhancePacketConn(listener)
	for index, expected := range []string{"first", "second"} {
		data, put, address, err := conn.WaitReadFrom()
		if err != nil {
			t.Fatal(err)
		}
		udpAddress, ok := address.(*net.UDPAddr)
		if string(data) != expected || !ok || udpAddress.IP.To4() != nil {
			t.Fatalf("IPv6 packet %d = (%q, %v), want %q and an IPv6 source", index, data, address, expected)
		}
		if index == 0 && udpAddress.Port != firstSender.LocalAddr().(*net.UDPAddr).Port {
			t.Fatalf("first IPv6 source port = %d, want %d", udpAddress.Port, firstSender.LocalAddr().(*net.UDPAddr).Port)
		}
		if index == 1 && udpAddress.Port != secondSender.LocalAddr().(*net.UDPAddr).Port {
			t.Fatalf("second IPv6 source port = %d, want %d", udpAddress.Port, secondSender.LocalAddr().(*net.UDPAddr).Port)
		}
		if put != nil {
			put()
		}
	}
}

func TestUDPAddrFromRawSockaddrPreservesIPv4MappedIPv6(t *testing.T) {
	var raw unix.RawSockaddrAny
	raw.Addr.Family = unix.AF_INET6
	sockaddr := (*unix.RawSockaddrInet6)(unsafe.Pointer(&raw))
	mappedAddress := net.ParseIP("::ffff:127.0.0.1").To16()
	copy(sockaddr.Addr[:], mappedAddress)

	address, ok := udpAddrFromRawSockaddr(&raw).(*net.UDPAddr)
	if !ok || len(address.IP) != net.IPv6len || !address.IP.Equal(mappedAddress) {
		t.Fatalf("mapped source address = %v, want %v as 16-byte IPv6", address, mappedAddress)
	}
}

func TestEnhanceUDPConnWaitReadFromPreservesEmptyDatagram(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	sender, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if _, err = sender.Write(nil); err != nil {
		t.Fatal(err)
	}

	conn := NewEnhancePacketConn(listener)
	data, put, addr, err := conn.WaitReadFrom()
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 0 || put != nil || addr == nil {
		t.Fatalf("empty datagram result = (%q, put=%t, addr=%v), want empty data, nil release, and source address", data, put != nil, addr)
	}
}
func TestEnhanceUDPConnReadFromPreservesEmptyDatagram(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	sender, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if _, err = sender.Write(nil); err != nil {
		t.Fatal(err)
	}

	conn := NewEnhancePacketConn(listener)
	n, addr, err := conn.ReadFrom(make([]byte, 1))
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 || addr == nil {
		t.Fatalf("ReadFrom returned (%d, %v), want zero bytes and source address", n, addr)
	}
}

func BenchmarkEnhanceUDPConnReadBurst(b *testing.B) {
	b.Run("recvmmsg", func(b *testing.B) {
		benchmarkEnhanceUDPConnReadBurst(b, true)
	})
	b.Run("recvmsg", func(b *testing.B) {
		benchmarkEnhanceUDPConnReadBurst(b, false)
	})
}

func benchmarkEnhanceUDPConnReadBurst(b *testing.B, batched bool) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer listener.Close()

	sender, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		b.Fatal(err)
	}
	defer sender.Close()

	conn := NewEnhancePacketConn(listener).(*enhanceUDPConn)
	payload := []byte{1}
	readPacket := conn.waitReadFromUnbatched
	if batched {
		readPacket = conn.WaitReadFrom
	}
	b.SetBytes(4 * int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		for range 4 {
			if _, err := sender.Write(payload); err != nil {
				b.Fatal(err)
			}
		}
		for range 4 {
			_, put, _, err := readPacket()
			if err != nil {
				b.Fatal(err)
			}
			if put != nil {
				put()
			}
		}
	}
}

func TestEnhanceUDPConnWaitReadFromHonorsDeadline(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	conn := NewEnhancePacketConn(listener)
	if err := conn.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	_, put, _, err := conn.WaitReadFrom()
	if put != nil {
		put()
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read error = %v, want deadline exceeded", err)
	}
}
