//go:build linux || android

package deadline

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/net/packet"
)

func TestEnhancePacketConnBatchReadHonorsDeadline(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	conn := NewEnhancePacketConn(packet.NewEnhancePacketConn(listener))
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
