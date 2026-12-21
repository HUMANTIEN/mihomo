//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"
	"testing"
	"time"

	ECommon "github.com/CHIZI-0618/sing-ebpf"
)

func TestUDPClientTableSweepIdle(t *testing.T) {
	table := &udpClientTable{}
	client := netip.MustParseAddrPort("192.168.1.10:40000")
	state := table.loadOrCreate(client)
	now := time.Now()
	state.lastActive.Store(now.UnixNano())

	if _, available := table.sweepIdleAt(now.Add(10*time.Second), 5*time.Minute); !available {
		t.Fatal("active entry should leave a pending expiry")
	}
	if _, loaded := table.load(client); !loaded {
		t.Fatal("active client state should not be reaped")
	}
	if table.count() != 1 {
		t.Fatalf("table count = %d, want 1", table.count())
	}

	state.lastActive.Store(now.Add(-10 * time.Minute).UnixNano())
	if _, available := table.sweepIdleAt(now, 5*time.Minute); available {
		t.Fatal("reaping the only entry should leave no pending expiry")
	}
	if _, loaded := table.load(client); loaded {
		t.Fatal("idle client state should be reaped")
	}
	if table.count() != 0 {
		t.Fatalf("table count = %d, want 0", table.count())
	}
}

func TestSharedUDPClientTableSweepIdle(t *testing.T) {
	table := &sharedUDPClientTable{}
	client := netip.MustParseAddrPort("192.168.1.20:40001")
	active := netip.MustParseAddrPort("192.0.2.20:443")
	idle := netip.MustParseAddrPort("192.0.2.21:443")
	activeToken := netip.MustParseAddr("127.128.0.1")
	idleToken := netip.MustParseAddr("127.128.0.2")
	activeFlow, idleFlow := new(ECommon.SharedPacketRewriteFlowHandle), new(ECommon.SharedPacketRewriteFlowHandle)
	now := time.Now()
	state, _, _ := table.bind(client, nil, ECommon.OriginalDestination{Destination: active}, activeToken, activeFlow, now.Add(-10*time.Minute))
	table.bind(client, nil, ECommon.OriginalDestination{Destination: idle}, idleToken, idleFlow, now.Add(-10*time.Minute))
	if _, hit := table.cachedPacketState(client, activeToken); hit == nil {
		t.Fatal("active peer's inbound packet missed its binding")
	}
	if released := table.sweepIdleAt(now, 5*time.Minute); len(released) != 1 || released[0] != idleFlow {
		t.Fatalf("released %v; want only the idle destination's kernel reference", released)
	}
	if _, hit := table.cachedPacketState(client, idleToken); hit != nil {
		t.Fatal("expired token still resolves to its previous destination")
	}
	if binding := state.redirectBinding(active); binding == nil || binding.flow != activeFlow {
		t.Fatal("active destination lost its reply mapping")
	}
	if released := table.sweepIdleAt(now.Add(6*time.Minute), 5*time.Minute); len(released) != 1 || released[0] != activeFlow {
		t.Fatalf("released %v; want the final active reference after idling", released)
	}
	if _, binding, released := table.bind(client, state, ECommon.OriginalDestination{Destination: idle}, idleToken, idleFlow, now); binding != nil || released != idleFlow {
		t.Fatal("late reply resurrected an expired client or leaked a flow reference")
	}
}
