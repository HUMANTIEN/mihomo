//go:build linux && with_ebpf && ebpf_integration

package sing_ebpf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/nat"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	LC "github.com/metacubex/mihomo/listener/config"
	D "github.com/miekg/dns"
	"github.com/sagernet/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Run on a disposable Linux host with /dev/net/tun and BPF, TC and netns
// privileges: go test -c -tags 'with_ebpf ebpf_integration' ./listener/sing_ebpf
// then sudo ./sing_ebpf.test -test.run '^TestRawSharedSocketAssign$' -test.v.
// The outer test process never attaches anything to its own network namespace.
func TestRawSharedSocketAssign(t *testing.T) {
	const child = "MIHOMO_TEST_RAW_SHARED_NETNS"
	if os.Getenv(child) != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run", "^TestRawSharedSocketAssign$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated eBPF round trip (requires Linux netns, TC/BPF privileges and /dev/net/tun): %v\n%s", err, out)
		}
		t.Logf("%s", out)
		return
	}
	current, err := os.Stat("/proc/self/ns/net")
	rawSharedMust(t, "stat test namespace", err)
	parent, err := os.Stat("/proc/" + strconv.Itoa(os.Getppid()) + "/ns/net")
	rawSharedMust(t, "stat parent namespace", err)
	if os.SameFile(current, parent) {
		t.Fatal("refusing to attach eBPF outside the disposable test namespace")
	}

	const tailName, lanName = "shellcrash-tailscale", "lan"
	const tailLink, lanLink = "tailscale0", "lan0"
	v4 := netip.MustParseAddr("100.86.33.2")
	v6 := netip.MustParseAddr("fd7a:115c:a1e0::86:2")
	other4 := netip.MustParseAddr("100.86.33.3")
	other6 := netip.MustParseAddr("fd7a:115c:a1e0::86:3")
	lan := netip.MustParseAddr("192.168.91.2")
	dest4 := netip.MustParseAddrPort("198.51.100.20:18765")
	dest6 := netip.MustParseAddrPort("[2001:db8::20]:18765")
	destLAN := netip.MustParseAddrPort("203.0.113.20:18765")
	otherLANPort := netip.AddrPortFrom(destLAN.Addr(), destLAN.Port()+1)
	fake4 := netip.MustParseAddrPort("198.18.0.20:18765")
	fake6 := netip.MustParseAddrPort("[fdfe:dcba:9876::20]:18765")
	resolver.EBFPFakeIPRanges.Set(netip.MustParsePrefix("198.18.0.0/16"), netip.MustParsePrefix("fdfe:dcba:9876::/96"))

	loopback, err := netlink.LinkByName("lo")
	rawSharedMust(t, "find gateway loopback", err)
	rawSharedMust(t, "bring gateway loopback up", netlink.LinkSetUp(loopback))
	gatewayTUN, err := newRawSharedTUN(t, tailLink)
	rawSharedMust(t, "create gateway raw TUN", err)
	client, err := newTCNamespace()
	rawSharedMust(t, "create client namespace", err)
	t.Cleanup(func() { rawSharedMust(t, "close client namespace", client.Close()) })
	clientNS, err := netns.GetFromPath(client.Path())
	rawSharedMust(t, "open client namespace", err)
	t.Cleanup(func() { rawSharedMust(t, "close client namespace fd", clientNS.Close()) })
	const lanPeer = "lan-client"
	rawSharedMust(t, "create LAN Ethernet pair", netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: lanLink}, PeerName: lanPeer, PeerNamespace: netlink.NsFd(clientNS),
	}))
	gatewayLAN, err := netlink.LinkByName(lanLink)
	rawSharedMust(t, "find LAN gateway", err)
	gatewayIP := netip.MustParseAddr("192.168.91.1")
	rawSharedMust(t, "address LAN gateway", addressRawSharedLink(gatewayLAN, netip.PrefixFrom(gatewayIP, 24)))

	var clientTUN *os.File
	rawSharedMust(t, "configure raw and Ethernet clients", bindInNamespace(client.Path(), func() error {
		var err error
		clientTUN, err = newRawSharedTUN(t, tailLink)
		if err != nil {
			return err
		}
		rawLink, err := netlink.LinkByName(tailLink)
		if err != nil {
			return err
		}
		for _, addr := range []netip.Addr{v4, other4, v6, other6} {
			if err := addressRawSharedLink(rawLink, netip.PrefixFrom(addr, addr.BitLen())); err != nil {
				return err
			}
		}
		for _, dest := range []netip.AddrPort{dest4, dest6, fake4, fake6} {
			route := &netlink.Route{
				LinkIndex: rawLink.Attrs().Index,
				Scope:     netlink.SCOPE_LINK,
				Dst:       rawSharedIPNet(netip.PrefixFrom(dest.Addr(), dest.Addr().BitLen())),
			}
			if err := netlink.RouteAdd(route); err != nil {
				return err
			}
		}
		peer, err := netlink.LinkByName(lanPeer)
		if err != nil {
			return err
		}
		if err := addressRawSharedLink(peer, netip.PrefixFrom(lan, 24)); err != nil {
			return err
		}
		return netlink.RouteAdd(&netlink.Route{LinkIndex: peer.Attrs().Index, Gw: gatewayIP.AsSlice(), Dst: rawSharedIPNet(netip.PrefixFrom(destLAN.Addr(), 32))})
	}))

	// Bridge raw IP in both directions; no Ethernet header, PI header, routing,
	// proxy, or userspace transport implementation exists between the TUN fds.
	denied := make(chan netip.Addr, 2)
	join := make(chan error, 2)
	t.Cleanup(func() {
		_ = gatewayTUN.Close()
		_ = clientTUN.Close()
		for range 2 {
			if err := <-join; !errors.Is(err, os.ErrClosed) {
				t.Errorf("raw TUN relay: %v", err)
			}
		}
	})
	go func() { join <- relayRawSharedPackets(clientTUN, gatewayTUN, nil) }()
	go func() {
		join <- relayRawSharedPackets(gatewayTUN, clientTUN, func(packet []byte) {
			// Observe that each unselected client actually injected a UDP
			// packet, so a routing/setup failure cannot pass the negative test.
			var src netip.Addr
			switch {
			case len(packet) >= 20 && packet[0]>>4 == 4 && packet[9] == unix.IPPROTO_UDP:
				src = netip.AddrFrom4([4]byte(packet[12:16]))
			case len(packet) >= 40 && packet[0]>>4 == 6 && packet[6] == unix.IPPROTO_UDP:
				src = netip.AddrFrom16([16]byte(packet[8:24]))
			}
			if src == other4 || src == other6 {
				denied <- src
			}
		})
	}()

	resolver.DefaultService = rawSharedDNS{}
	echo := &rawSharedEcho{
		nat:      nat.New(),
		failures: make(chan error, 1),
		inbounds: map[rawSharedFlow]string{
			{v4, dest4}: tailName, {v6, dest6}: tailName,
			{v4, fake4}: tailName, {v6, fake6}: tailName,
			{lan, destLAN}: lanName, {lan, otherLANPort}: lanName,
		},
	}
	t.Cleanup(func() {
		select {
		case err := <-echo.failures:
			t.Error(err)
		default:
		}
	})
	lanInbound := startRawSharedInbound(t, echo, lanName, lanLink, "packet_rewrite", false, lan)
	t.Cleanup(func() { rawSharedMust(t, "close LAN inbound", lanInbound.Close()) })
	checkRawSharedUDPExpiry(t, client, lanInbound.sharedRewrite, lan, destLAN, otherLANPort, lanName)
	checkRawSharedEcho(t, client, rawSharedFlow{lan, destLAN}, lanName)
	checkRawSharedDNS(t, client, lan, netip.AddrPortFrom(destLAN.Addr(), 53))

	tailInbound := startRawSharedInbound(t, echo, tailName, tailLink, "socket_assign", true, v4, v6)
	t.Cleanup(func() { rawSharedMust(t, "close Tailnet inbound", tailInbound.Close()) })
	checkRawSharedAttachment(t, tailInbound, tailLink)
	for _, flow := range []rawSharedFlow{{v4, dest4}, {v6, dest6}, {v4, fake4}, {v6, fake6}} {
		checkRawSharedEcho(t, client, flow, tailName)
	}
	checkRawSharedEcho(t, client, rawSharedFlow{lan, destLAN}, lanName)
	checkRawSharedDNS(t, client, v4, netip.AddrPortFrom(dest4.Addr(), 53))
	checkRawSharedDNS(t, client, v6, netip.AddrPortFrom(dest6.Addr(), 53))
	for _, flow := range []rawSharedFlow{{other4, dest4}, {other6, dest6}, {other4, fake4}, {other6, fake6}} {
		checkRawSharedDenied(t, client, flow.source, flow.dest, denied)
	}

	rawSharedMust(t, "close Tailnet inbound before final LAN probe", tailInbound.Close())
	checkRawSharedEcho(t, client, rawSharedFlow{lan, destLAN}, lanName)
}

func rawSharedMust(t *testing.T, operation string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", operation, err)
	}
}

func rawSharedIPNet(prefix netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: prefix.Addr().AsSlice(), Mask: net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())}
}

func newRawSharedTUN(t *testing.T, name string) (*os.File, error) {
	tun := &netlink.Tuntap{
		LinkAttrs: netlink.LinkAttrs{Name: name}, Mode: netlink.TUNTAP_MODE_TUN,
		Flags: netlink.TUNTAP_MULTI_QUEUE_DEFAULTS, NonPersist: true, Queues: 1,
	}
	if err := netlink.LinkAdd(tun); err != nil {
		return nil, err
	}
	fd := tun.Fds[0]
	t.Cleanup(func() { _ = fd.Close() })
	return fd, netlink.LinkSetUp(tun)
}

func addressRawSharedLink(link netlink.Link, ip netip.Prefix) error {
	addr := &netlink.Addr{IPNet: rawSharedIPNet(ip)}
	if ip.Addr().Is6() {
		addr.Flags = unix.IFA_F_NODAD
	}
	if err := netlink.AddrAdd(link, addr); err != nil {
		return err
	}
	return netlink.LinkSetUp(link)
}

func relayRawSharedPackets(dst, src *os.File, observe func([]byte)) error {
	frame := make([]byte, 65536)
	for {
		n, err := src.Read(frame)
		if err != nil {
			return err
		}
		written, err := dst.Write(frame[:n])
		if err != nil {
			return err
		}
		if written != n {
			return io.ErrShortWrite
		}
		if observe != nil {
			observe(frame[:n])
		}
	}
}

type rawSharedFlow struct {
	source netip.Addr
	dest   netip.AddrPort
}

type rawSharedEcho struct {
	nat       C.NatTable
	callbacks utils.Callback[P.RuleProvider]
	inbounds  map[rawSharedFlow]string
	failures  chan error
}

func (e *rawSharedEcho) NatTable() C.NatTable                   { return e.nat }
func (*rawSharedEcho) Providers() map[string]P.ProxyProvider    { return nil }
func (*rawSharedEcho) RuleProviders() map[string]P.RuleProvider { return nil }
func (e *rawSharedEcho) RuleUpdateCallback() *utils.Callback[P.RuleProvider] {
	return &e.callbacks
}

const rawSharedPayload = "raw-shared-echo"

func (e *rawSharedEcho) report(err error) {
	select {
	case e.failures <- err:
	default:
	}
}

func (e *rawSharedEcho) reply(metadata *C.Metadata, network C.NetWork, payload []byte) []byte {
	name, found := e.inbounds[rawSharedFlow{metadata.SrcIP, metadata.AddrPort()}]
	if !found || metadata.Type != C.EBPF || metadata.NetWork != network ||
		metadata.SrcPort == 0 || metadata.InName != name || string(payload) != rawSharedPayload {
		e.report(fmt.Errorf("unexpected intercepted flow %s from %v:%d to %v on %q", metadata.NetWork, metadata.SrcIP, metadata.SrcPort, metadata.AddrPort(), metadata.InName))
	}
	return fmt.Appendf(nil, "%s:%s", metadata.InName, payload)
}

func (e *rawSharedEcho) HandleTCPConn(conn net.Conn, metadata *C.Metadata) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	var payload [len(rawSharedPayload)]byte
	if _, err := io.ReadFull(conn, payload[:]); err != nil {
		e.report(fmt.Errorf("read TCP request: %w", err))
		return
	}
	if _, err := conn.Write(e.reply(metadata, C.TCP, payload[:])); err != nil {
		e.report(fmt.Errorf("write TCP reply: %w", err))
	}
}

func (e *rawSharedEcho) HandleUDPPacket(packet C.UDPPacket, metadata *C.Metadata) {
	defer packet.Drop()
	if _, err := packet.WriteBack(e.reply(metadata, C.UDP, packet.Data()), metadata.UDPAddr()); err != nil {
		e.report(fmt.Errorf("write UDP reply: %w", err))
	}
}

func startRawSharedInbound(t *testing.T, echo *rawSharedEcho, name, iface, plane string, ipv6 bool, clients ...netip.Addr) *Inbound {
	t.Helper()
	enabled, disabled := true, false
	var sources []netip.Prefix
	for _, addr := range clients {
		sources = append(sources, netip.PrefixFrom(addr, addr.BitLen()))
	}
	listener, err := New(t.Context(), LC.EBPF{
		Network: []string{"tcp", "udp"},
		Local:   LC.EBPFLocal{Enable: &disabled},
		Shared: LC.EBPFShared{
			Enable: &enabled, DataPlane: plane, Interface: []string{iface}, IPv6: &ipv6,
			DNSMode: "respect_policy", IncludeSourceCIDR: sources, BypassPrivateAddress: &enabled,
			StrictSource: plane == "socket_assign",
		},
	}, echo, inbound.WithInName(name))
	rawSharedMust(t, "start "+name+" on "+iface, err)
	return listener.(*Inbound)
}

func checkRawSharedAttachment(t *testing.T, inbound *Inbound, name string) {
	t.Helper()
	inbound.tcDataPlaneAccess.RLock()
	defer inbound.tcDataPlaneAccess.RUnlock()
	runtime := inbound.tcDataPlane
	if runtime == nil {
		t.Fatal("Tailnet socket-assignment runtime did not start")
	}
	attachments := runtime.AttachmentDiagnostics()
	if len(attachments) != 1 || attachments[0].InterfaceName != name || attachments[0].Role != "shared" || attachments[0].Framing != "l3" {
		t.Fatalf("want only shared raw-IP attachment on %s, got %+v", name, attachments)
	}
	diag := runtime.TCDiagnostics()
	t.Logf("%s raw-IP attachment=%s, TCP lookup=%s, UDP lookup=%s, backend selections=%+v", name, attachments[0].Mechanism, diag.ListenerLookupMode, diag.UDPListenerLookupMode, diag.Selections)
}

func dialRawShared(t *testing.T, client *tcNamespace, network string, source netip.Addr, dest netip.AddrPort, timeout time.Duration) net.Conn {
	t.Helper()
	ip := source.AsSlice()
	dialer := net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: ip}}
	if network == "udp" {
		dialer.LocalAddr = &net.UDPAddr{IP: ip}
	}
	if source.Is4() {
		network += "4"
	} else {
		network += "6"
	}
	var conn net.Conn
	err := bindInNamespace(client.Path(), func() error {
		var err error
		conn, err = dialer.Dial(network, dest.String())
		return err
	})
	rawSharedMust(t, fmt.Sprintf("dial %s from %v to %v", network, source, dest), err)
	rawSharedMust(t, "set probe deadline", conn.SetDeadline(time.Now().Add(timeout)))
	return conn
}

func checkRawSharedUDPExpiry(t *testing.T, client *tcNamespace, shared *sharedRewrite, source netip.Addr, active, idle netip.AddrPort, name string) {
	t.Helper()
	var socket *net.UDPConn
	rawSharedMust(t, "open a single LAN UDP source socket", bindInNamespace(client.Path(), func() error {
		var err error
		socket, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(source, 0)))
		return err
	}))
	defer socket.Close()
	probe := func(dest netip.AddrPort) {
		t.Helper()
		rawSharedMust(t, "set LAN UDP probe deadline", socket.SetDeadline(time.Now().Add(4*time.Second)))
		_, err := socket.WriteToUDPAddrPort([]byte(rawSharedPayload), dest)
		rawSharedMust(t, "send LAN UDP request", err)
		var reply [64]byte
		n, from, err := socket.ReadFromUDPAddrPort(reply[:])
		rawSharedMust(t, "read LAN UDP reply", err)
		if from != dest || string(reply[:n]) != name+":"+rawSharedPayload {
			t.Fatalf("UDP probe to %v got %q from %v", dest, reply[:n], from)
		}
	}
	probe(idle)
	probe(active)

	sourcePort := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	shard := shared.sharedUDPClientTable.clientShard(sourcePort)
	shard.access.RLock()
	state := shard.clients[sourcePort]
	shard.access.RUnlock()
	if state == nil {
		t.Fatal("LAN UDP socket did not create shared bindings")
	}
	now := time.Now()
	state.access.Lock()
	idleBinding, activeBinding := state.bindings[idle], state.bindings[active]
	if idleBinding != nil {
		idleBinding.lastActive = now.Add(-10 * time.Minute)
	}
	state.access.Unlock()
	if idleBinding == nil || activeBinding == nil {
		t.Fatal("expected two LAN destinations on the same UDP source socket")
	}
	shared.releaseFlows(shared.sharedUDPClientTable.sweepIdleAt(now, 5*time.Minute))
	state.access.Lock()
	remaining, old := state.bindings[active], state.bindings[idle]
	state.access.Unlock()
	if remaining != activeBinding || old != nil {
		t.Fatal("UDP reap must remove only the idle destination")
	}
	backend := shared.sharedBackendInstance()
	checkToken := func(binding *sharedUDPRedirectBinding) error {
		_, ref, err := backend.LookupFlow(unix.IPPROTO_UDP, sourcePort, netip.AddrPortFrom(binding.address, shared.listeners.selectedPort()))
		shared.releaseFlow(ref)
		return err
	}
	if err := checkToken(idleBinding); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("expired LAN UDP binding still owns a kernel token: %v", err)
	}
	rawSharedMust(t, "active LAN UDP binding still owns its kernel token", checkToken(activeBinding))
	probe(active)
	probe(idle)
	t.Log("idle UDP destination released its kernel token while the same source socket stayed active")
}

func checkRawSharedEcho(t *testing.T, client *tcNamespace, flow rawSharedFlow, name string) {
	t.Helper()
	want := name + ":" + rawSharedPayload
	for _, network := range []string{"tcp", "udp"} {
		conn := dialRawShared(t, client, network, flow.source, flow.dest, 4*time.Second)
		defer conn.Close()
		_, err := io.WriteString(conn, rawSharedPayload)
		rawSharedMust(t, "write "+network+" echo request", err)
		buf := make([]byte, len(want)+1)
		var n int
		if network == "tcp" {
			n, err = io.ReadFull(conn, buf[:len(want)])
		} else {
			n, err = conn.Read(buf)
		}
		rawSharedMust(t, fmt.Sprintf("read %s reply from original destination %v toward %v", network, flow.dest, flow.source), err)
		if string(buf[:n]) != want {
			t.Fatalf("%s %v -> %v returned %q, want %q", network, flow.source, flow.dest, buf[:n], want)
		}
		t.Logf("%s %v -> %v: echoed through %s", network, flow.source, flow.dest, name)
	}
}

type rawSharedDNS struct{}

func (rawSharedDNS) ServeMsg(_ context.Context, msg *D.Msg) (*D.Msg, error) {
	if len(msg.Question) != 1 || msg.Question[0].Name != "test.example." {
		return nil, errors.New("unexpected eBPF DNS request")
	}
	r := new(D.Msg)
	r.SetReply(msg)
	r.Answer = []D.RR{&D.A{
		Hdr: D.RR_Header{Name: msg.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 30},
		A:   net.IPv4(203, 0, 113, 55),
	}}
	return r, nil
}

func checkRawSharedDNS(t *testing.T, client *tcNamespace, source netip.Addr, dest netip.AddrPort) {
	t.Helper()
	query := new(D.Msg).SetQuestion("test.example.", D.TypeA)
	for _, network := range []string{"tcp", "udp"} {
		conn := dialRawShared(t, client, network, source, dest, 4*time.Second)
		defer conn.Close()
		reply, _, err := (&D.Client{Net: network, Timeout: 4 * time.Second}).ExchangeWithConn(query, &D.Conn{Conn: conn})
		rawSharedMust(t, "query intercepted DNS via "+network, err)
		var answer *D.A
		if len(reply.Answer) == 1 {
			answer, _ = reply.Answer[0].(*D.A)
		}
		if reply.Rcode != D.RcodeSuccess || answer == nil || !answer.A.Equal(net.IPv4(203, 0, 113, 55)) {
			t.Fatalf("unexpected %s DNS response from %v: %v", network, dest, reply)
		}
		t.Logf("%s DNS %v -> %v: core resolver replied", network, source, dest)
	}
}

func checkRawSharedDenied(t *testing.T, client *tcNamespace, source netip.Addr, dest netip.AddrPort, denied <-chan netip.Addr) {
	t.Helper()
	conn := dialRawShared(t, client, "udp", source, dest, 500*time.Millisecond)
	defer conn.Close()
	_, err := io.WriteString(conn, rawSharedPayload)
	rawSharedMust(t, "send from unselected Tailnet client", err)
	select {
	case got := <-denied:
		if got != source {
			t.Fatalf("observed unselected source %v, want %v", got, source)
		}
	case <-time.After(time.Second):
		t.Fatalf("packet from unselected source %v never reached gateway TUN", source)
	}
	var reply [64]byte
	if n, err := conn.Read(reply[:]); !errors.Is(err, os.ErrDeadlineExceeded) &&
		!errors.Is(err, unix.ECONNREFUSED) && !errors.Is(err, unix.ENETUNREACH) && !errors.Is(err, unix.EHOSTUNREACH) {
		t.Fatalf("unselected source %v: reply=%q error=%v; want no proxy reply", source, reply[:n], err)
	}
	t.Logf("udp %v -> %v: injected into gateway TUN, no proxy reply", source, dest)
}
