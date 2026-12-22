//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ECommon "github.com/CHIZI-0618/sing-ebpf"
	"github.com/metacubex/mihomo/component/resolver"

	D "github.com/miekg/dns"
)

func TestDNSRelayBudgetsAndFairness(t *testing.T) {
	for _, protocol := range []dnsRelayProtocol{dnsRelayUDP, dnsRelayTCP} {
		t.Run(map[dnsRelayProtocol]string{dnsRelayUDP: "UDP", dnsRelayTCP: "TCP"}[protocol], func(t *testing.T) {
			limiter := newDNSRelayLimiter(context.Background())
			for index := range limiter.budgets {
				limiter.budgets[index].limit = 8
				limiter.budgets[index].share = 2
			}
			var tickets []dnsRelayTicket
			defer limiter.close()
			defer func() {
				for _, ticket := range tickets {
					ticket.release()
				}
			}()
			acquire := func(p dnsRelayProtocol, client string, admitted bool) {
				t.Helper()
				ticket := limiter.acquire(p, netip.MustParseAddr(client))
				if ticket.owner == nil {
					t.Fatal("live limiter rejected ticket tracking")
				}
				tickets = append(tickets, ticket)
				if (ticket.budget != nil) != admitted {
					t.Fatalf("admission for %s = %v, want %v", client, ticket.budget != nil, admitted)
				}
			}
			for range 4 {
				acquire(protocol, "192.0.2.1", true)
			}
			acquire(protocol, "::ffff:192.0.2.1", false)
			for range 2 {
				acquire(protocol, "192.0.2.2", true)
			}
			acquire(protocol, "192.0.2.2", false)
			for range 2 {
				acquire(protocol, "192.0.2.3", true)
			}
			acquire(protocol, "192.0.2.4", false)
			acquire(protocol^1, "192.0.2.1", true)
		})
	}
}

func TestDNSRelayTicketReturnsCapacity(t *testing.T) {
	limiter := newDNSRelayLimiter(nil)
	defer limiter.close()
	limiter.budgets[dnsRelayUDP].limit = 1
	client := netip.MustParseAddr("192.0.2.1")
	first := limiter.acquire(dnsRelayUDP, client)
	if first.budget == nil {
		t.Fatal("first query was rejected")
	}
	first.release()
	if len(limiter.budgets[dnsRelayUDP].byClient) != 0 {
		t.Fatal("finished client retained a fairness entry")
	}
	next := limiter.acquire(dnsRelayUDP, client)
	if next.budget == nil {
		next.release()
		t.Fatal("finished query did not return its slot")
	}
	next.release()
}

func awaitDNSRelay(t *testing.T, event <-chan struct{}) {
	t.Helper()
	select {
	case <-event:
	case <-time.After(2 * time.Second):
		t.Fatal("DNS relay event did not complete")
	}
}

func TestDNSRelayStalledUDPLeavesReaderAvailable(t *testing.T) {
	limiter := newDNSRelayLimiter(context.Background())
	limiter.budgets[dnsRelayUDP].limit = 2
	blocked := make(chan struct{})
	started := make(chan struct{})
	secondReply := make(chan struct{})
	ordinaryPacket := make(chan struct{})
	var unblock sync.Once
	defer limiter.close()
	defer unblock.Do(func() { close(blocked) })
	var retained atomic.Int32
	retain := func() bool { retained.Add(1); return true }
	release := func() { retained.Add(-1) }
	refuse := func() { t.Error("query below capacity was refused") }
	// This is the reader's dispatch sequence. A stalled resolver must allow
	// both the next DNS query and the next ordinary datagram to be dispatched.
	go func() {
		limiter.startUDP(netip.MustParseAddr("192.0.2.1"), retain, release, func() {
			close(started)
			<-blocked
		}, refuse)
		limiter.startUDP(netip.MustParseAddr("192.0.2.2"), retain, release, func() {
			close(secondReply)
		}, refuse)
		close(ordinaryPacket)
	}()
	awaitDNSRelay(t, started)
	awaitDNSRelay(t, secondReply)
	awaitDNSRelay(t, ordinaryPacket)
	unblock.Do(func() { close(blocked) })
	limiter.close()
	if retained.Load() != 0 {
		t.Fatal("finished UDP relays leaked binding leases")
	}
}

func TestDNSRelayCloseCancelsAndWaitsForRelease(t *testing.T) {
	limiter := newDNSRelayLimiter(context.Background())
	canceled := make(chan struct{})
	finish := make(chan struct{})
	closed := make(chan struct{})
	var unblock sync.Once
	defer limiter.close()
	defer unblock.Do(func() { close(finish) })
	var retained atomic.Int32
	if !limiter.startUDP(netip.MustParseAddr("192.0.2.1"), func() bool {
		retained.Add(1)
		return true
	}, func() {
		retained.Add(-1)
	}, func() {
		<-limiter.ctx.Done()
		close(canceled)
		<-finish
	}, func() { t.Error("unexpected refusal") }) {
		t.Fatal("initial UDP query was rejected")
	}
	go func() { limiter.close(); close(closed) }()
	awaitDNSRelay(t, canceled)
	select {
	case <-closed:
		t.Fatal("close returned while the reply binding was in use")
	default:
	}
	if limiter.startUDP(netip.Addr{}, func() bool {
		t.Error("closed limiter retained a binding")
		return true
	}, func() {}, func() { t.Error("closed limiter ran DNS work") }, func() { t.Error("closed limiter wrote a refusal") }) {
		t.Fatal("closed limiter admitted a query")
	}
	unblock.Do(func() { close(finish) })
	awaitDNSRelay(t, closed)
	if retained.Load() != 0 {
		t.Fatal("close returned before releasing the UDP binding")
	}
}

func TestDNSRelayCloseWaitsForSynchronousRefusal(t *testing.T) {
	limiter := newDNSRelayLimiter(context.Background())
	limiter.budgets[dnsRelayUDP].limit = 0
	refusing := make(chan struct{})
	finish := make(chan struct{})
	closed := make(chan struct{})
	var unblock sync.Once
	defer limiter.close()
	defer unblock.Do(func() { close(finish) })
	go limiter.startUDP(netip.MustParseAddr("192.0.2.1"), func() bool { return true }, func() {}, func() {
		t.Error("overload query started resolver work")
	}, func() {
		close(refusing)
		<-finish
	})
	awaitDNSRelay(t, refusing)
	go func() { limiter.close(); close(closed) }()
	awaitDNSRelay(t, limiter.ctx.Done())
	select {
	case <-closed:
		t.Fatal("shutdown overtook a synchronous REFUSED reply")
	default:
	}
	unblock.Do(func() { close(finish) })
	awaitDNSRelay(t, closed)
}

func TestDNSRelayTCPParentCancellationInterruptsRead(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	inbound := &Inbound{ctx: parent}
	defer inbound.dnsLimiter().close()
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	inbound.startTCPDNSRelay(inbound.cgroupDNSContext(), server, netip.MustParseAddr("192.0.2.1"))
	cancel()
	closed := make(chan struct{})
	go func() { inbound.dnsLimiter().close(); close(closed) }()
	awaitDNSRelay(t, closed)
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := client.Read(b[:]); err != io.EOF {
		t.Fatalf("canceled TCP connection read error = %v, want EOF", err)
	}
	if ticket := inbound.dnsLimiter().acquire(dnsRelayTCP, netip.Addr{}); ticket.owner != nil {
		ticket.release()
		t.Fatal("parent-canceled limiter admitted a connection")
	}
}

func TestDNSRelayAnswerContextsFollowLifetime(t *testing.T) {
	type contextKey struct{}
	parent := context.WithValue(context.Background(), contextKey{}, "parent-value")
	inbound := &Inbound{
		ctx: parent,
		dnsAnswerPolicies: dnsAnswerPolicies{
			local:  resolver.DNSAnswerPolicy{Mode: "real-ip", IPv6: dnsIPv6Off},
			shared: resolver.DNSAnswerPolicy{Mode: "fake-ip", IPv6: dnsIPv6Off},
		},
	}
	shared := &sharedRewrite{inbound: inbound}
	contexts := []context.Context{
		inbound.cgroupDNSContext(),
		inbound.tcDNSContext(ECommon.TCPathShared, 0, netip.Addr{}),
		shared.dnsContext(netip.Addr{}, 0),
	}
	inbound.dnsLimiter().close()
	for index, ctx := range contexts {
		policy, ok := resolver.DNSAnswerPolicyFromContext(ctx)
		mode := "fake-ip"
		if index == 0 {
			mode = "real-ip"
		}
		if !ok || policy.Mode != mode || policy.IPv6 != dnsIPv6Off {
			t.Fatalf("context %d lost its DNS answer policy: %+v", index, policy)
		}
		if ctx.Err() != context.Canceled || ctx.Value(contextKey{}) != "parent-value" {
			t.Fatalf("context %d lost its lifetime or parent values", index)
		}
	}
}

func TestDNSRelayAdmissionCloseRace(t *testing.T) {
	for range 20 {
		limiter := newDNSRelayLimiter(context.Background())
		start := make(chan struct{})
		var callers sync.WaitGroup
		for range 8 {
			callers.Add(1)
			go func() {
				defer callers.Done()
				<-start
				ticket := limiter.acquire(dnsRelayUDP, netip.Addr{})
				if ticket.owner != nil {
					ticket.release()
				}
			}()
		}
		close(start)
		limiter.close()
		callers.Wait()
		limiter.close()
		if limiter.budgets[dnsRelayUDP].active != 0 {
			t.Fatal("concurrent close leaked a slot")
		}
	}
}

func TestDNSRelayUDPBindingSurvivesUntilReply(t *testing.T) {
	var table udpClientTable
	client := netip.MustParseAddrPort("192.0.2.1:10000")
	destination := netip.MustParseAddrPort("192.0.2.53:53")
	table.setDirectBinding(client, destination, nil, 1)
	state, _ := table.load(client)
	state.lastActive.Store(time.Now().Add(-time.Hour).UnixNano())
	if !table.retainDNS(client, state) {
		t.Fatal("could not retain live UDP mapping")
	}
	table.sweepIdleAt(time.Now(), time.Minute)
	table.delete(client, state)
	if current, ok := table.load(client); !ok || current != state {
		t.Fatal("pending DNS lost its reply mapping")
	}
	table.releaseDNS(state)
	table.sweepIdleAt(time.Now().Add(time.Hour), time.Minute)
	if _, ok := table.load(client); ok {
		t.Fatal("completed DNS mapping never expired")
	}
	if table.retainDNS(client, state) {
		t.Fatal("late DNS query retained an expired client")
	}
}

func TestDNSRelaySharedBindingExpiryAndReplacement(t *testing.T) {
	var table sharedUDPClientTable
	client := netip.MustParseAddrPort("192.0.2.1:10000")
	destination := netip.MustParseAddrPort("192.0.2.53:53")
	idleDestination := netip.MustParseAddrPort("192.0.2.54:53")
	token := netip.MustParseAddr("127.128.0.1")
	nextToken := netip.MustParseAddr("127.128.0.2")
	idleToken := netip.MustParseAddr("127.128.0.3")
	flow, nextFlow, idleFlow := new(ECommon.SharedPacketRewriteFlowHandle), new(ECommon.SharedPacketRewriteFlowHandle), new(ECommon.SharedPacketRewriteFlowHandle)
	old := time.Now().Add(-time.Hour)
	state, binding, _ := table.bind(client, nil, ECommon.OriginalDestination{Destination: destination}, token, flow, old)
	table.bind(client, nil, ECommon.OriginalDestination{Destination: idleDestination}, idleToken, idleFlow, old)
	for range 2 {
		if !table.retainDNS(client, state, binding) {
			t.Fatal("could not retain the exact DNS binding")
		}
	}
	if released := table.sweepIdleAt(time.Now(), time.Minute); len(released) != 1 || released[0] != idleFlow {
		t.Fatalf("expiry released %v, want only unrelated idle destination", released)
	}
	_, replacement, released := table.bind(client, nil, ECommon.OriginalDestination{Destination: destination}, nextToken, nextFlow, time.Now())
	if released != nil || replacement == binding {
		t.Fatal("replacement prematurely released an in-flight DNS flow")
	}
	if released := state.releaseDNS(binding); released != nil {
		t.Fatal("first completion released a flow still used by another query")
	}
	if released := state.releaseDNS(binding); released != flow {
		t.Fatal("last completion did not release the retired flow")
	}
	if current := state.redirectBinding(destination); current != replacement {
		t.Fatal("late DNS completion replaced the current destination binding")
	}
	table.sweepIdleAt(time.Now().Add(time.Hour), time.Minute)
	if table.retainDNS(client, state, replacement) {
		t.Fatal("late query resurrected an expired shared binding")
	}
	if _, binding, released := table.bind(client, state, ECommon.OriginalDestination{Destination: destination}, token, flow, time.Now()); binding != nil || released != flow {
		t.Fatal("late reply resurrected an expired client or leaked a flow")
	}
}

func TestDNSRelayRefusedResponse(t *testing.T) {
	var request D.Msg
	request.SetQuestion("example.org.", D.TypeAAAA)
	request.Id = 1234
	request.RecursionDesired = true
	query, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	packed, ok := refusedDNSReply(query)
	if !ok {
		t.Fatal("valid query did not get a refusal")
	}
	var reply D.Msg
	if err := reply.Unpack(packed); err != nil {
		t.Fatal(err)
	}
	if !reply.Response || reply.Rcode != D.RcodeRefused || reply.Id != request.Id || !reply.RecursionAvailable || !reply.RecursionDesired {
		t.Fatalf("invalid REFUSED header: %+v", reply.MsgHdr)
	}
	if len(reply.Question) != 1 || reply.Question[0] != request.Question[0] {
		t.Fatal("REFUSED response lost the query question")
	}
	if len(packed) > D.MinMsgSize {
		t.Fatal("non-EDNS refusal exceeded 512 bytes")
	}
	request.Question = make([]D.Question, 100)
	for index := range request.Question {
		request.Question[index] = D.Question{Name: "example.org.", Qtype: D.TypeA, Qclass: D.ClassINET}
	}
	largeQuery, err := request.Pack()
	if err != nil {
		t.Fatal(err)
	}
	largeReply, ok := refusedDNSReply(largeQuery)
	if !ok || len(largeReply) > D.MinMsgSize {
		t.Fatal("oversized question section produced an oversized refusal")
	}
	if err := reply.Unpack(largeReply); err != nil || !reply.Response || reply.Rcode != D.RcodeRefused || reply.Id != request.Id {
		t.Fatal("oversized question section did not receive a valid REFUSED response")
	}
	for _, invalid := range [][]byte{nil, query[:11], packed} {
		if _, ok := refusedDNSReply(invalid); ok {
			t.Fatal("malformed packet or response produced a REFUSED answer")
		}
	}
}
