//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	ECommon "github.com/CHIZI-0618/sing-ebpf"
	"github.com/metacubex/mihomo/adapter/inbound"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"

	E "github.com/metacubex/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

func (s *sharedRewrite) NewConnection(conn net.Conn) {
	backend := s.sharedBackendInstance()
	if backend == nil {
		_ = conn.Close()
		return
	}
	client, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		_ = conn.Close()
		return
	}
	tokenDestination, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		_ = conn.Close()
		return
	}
	original, flow, err := backend.LookupFlow(ECommon.ProtocolTCP, client, tokenDestination)
	if errors.Is(err, unix.ENOENT) {
		s.tcpWarnings.warn(s.inbound.logWarn, "missing shared-network TCP redirect state: client=", client)
		_ = conn.Close()
		return
	}
	if err != nil {
		s.tcpWarnings.warn(s.inbound.logWarn, "lookup shared-network TCP original destination: ", err)
		_ = conn.Close()
		return
	}
	if hijackDNS(s.inbound.sharedDNSMode, original.Destination) {
		go s.relayTCPDNS(conn, flow, client.Addr())
		return
	}
	wrapped := &sharedRewriteConn{Conn: conn, shared: s, flow: flow}
	metadata := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.EBPF,
		DstIP:   original.Destination.Addr().Unmap(),
		DstPort: original.Destination.Port(),
		SrcIP:   client.Addr().Unmap(),
		SrcPort: client.Port(),
	}
	inbound.ApplyAdditions(metadata, s.inbound.additions...)
	s.inbound.tunnel.HandleTCPConn(wrapped, metadata)
}

type sharedRewriteConn struct {
	net.Conn
	shared *sharedRewrite
	flow   *ECommon.SharedPacketRewriteFlowHandle
	once   sync.Once
}

func (c *sharedRewriteConn) Close() error {
	c.once.Do(func() {
		c.shared.releaseFlow(c.flow)
	})
	return c.Conn.Close()
}

func (s *sharedRewrite) NewPacket(data []byte, oob []byte, source netip.AddrPort) {
	backend := s.sharedBackendInstance()
	if backend == nil {
		return
	}
	tokenAddress, _, _, err := packetDestinationsFromOOB(oob)
	if err != nil {
		s.udpWarnings.packetInfo.warn(s.inbound.logWarn, "read shared-network UDP token address: ", err)
		return
	}
	client := source
	tokenDestination := netip.AddrPortFrom(tokenAddress, s.listeners.selectedPort())
	clientState, binding := s.sharedUDPClientTable.cachedPacketState(client, tokenAddress)
	if binding == nil {
		original, flow, err := backend.LookupFlow(ECommon.ProtocolUDP, client, tokenDestination)
		if err != nil {
			s.udpWarnings.originalDestination.warn(s.inbound.logWarn, "lookup shared-network UDP original destination: ", err)
			return
		}
		var released *ECommon.SharedPacketRewriteFlowHandle
		clientState, binding, released = s.sharedUDPClientTable.bind(client, nil, original, tokenAddress, flow, time.Now())
		s.releaseFlow(released)
	}
	destination := binding.original.Destination
	if hijackDNS(s.inbound.sharedDNSMode, destination) {
		s.relaySharedUDPDNS(s.dnsContext(client.Addr(), binding.flow.InterfaceIndex()), data, client, clientState, destination)
		return
	}
	s.forwardSharedUDP(data, client, destination, clientState)
}

func (s *sharedRewrite) forwardSharedUDP(data []byte, client netip.AddrPort, destination netip.AddrPort, clientState *sharedUDPClientState) {
	metadata := &C.Metadata{
		NetWork: C.UDP,
		Type:    C.EBPF,
		DstIP:   destination.Addr().Unmap(),
		DstPort: destination.Port(),
		SrcIP:   client.Addr().Unmap(),
		SrcPort: client.Port(),
	}
	inbound.ApplyAdditions(metadata, s.inbound.additions...)
	packet := &sharedRewritePacket{
		shared:      s,
		client:      client,
		clientState: clientState,
		data:        data,
		lAddr:       N.NewCustomAddr(C.EBPF.String(), client.String(), net.UDPAddrFromAddrPort(client)),
	}
	s.inbound.tunnel.HandleUDPPacket(packet, metadata)
}

func (s *sharedRewrite) relayTCPDNS(conn net.Conn, flow *ECommon.SharedPacketRewriteFlowHandle, source netip.Addr) {
	wrapped := &sharedRewriteConn{Conn: conn, shared: s, flow: flow}
	if err := resolver.RelayDnsConn(s.dnsContext(source, flow.InterfaceIndex()), wrapped, resolver.DefaultDnsReadTimeout); err != nil {
		s.udpWarnings.cleanup.warn(s.inbound.logWarn, "relay hijacked shared TCP DNS: ", err)
	}
}

func (s *sharedRewrite) releaseFlows(flows []*ECommon.SharedPacketRewriteFlowHandle) {
	for _, flow := range flows {
		s.releaseFlow(flow)
	}
}

func (s *sharedRewrite) releaseFlow(flow *ECommon.SharedPacketRewriteFlowHandle) {
	if flow == nil {
		return
	}
	backend := s.sharedBackendInstance()
	if backend == nil {
		return
	}
	if err := backend.ReleaseFlow(flow); err != nil {
		s.udpWarnings.cleanup.warn(s.inbound.logWarn, "release shared-network flow: ", err)
	}
}

type sharedRewritePacket struct {
	shared      *sharedRewrite
	client      netip.AddrPort
	clientState *sharedUDPClientState
	data        []byte
	lAddr       net.Addr
}

func (p *sharedRewritePacket) Data() []byte {
	return p.data
}

func (p *sharedRewritePacket) WriteBack(b []byte, addr net.Addr) (int, error) {
	destination, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, E.New("invalid UDP reply address")
	}
	p.shared.lifecycleAccess.RLock()
	defer p.shared.lifecycleAccess.RUnlock()
	if p.clientState == nil {
		return 0, E.New("missing shared-network UDP state for ", p.client)
	}
	destinationAddress := destination.AddrPort()
	binding := p.clientState.redirectBinding(destinationAddress)
	if binding == nil {
		var err error
		binding, err = p.reserveReplyBinding(destinationAddress)
		if err != nil {
			return 0, E.Cause(err, "recover missing shared-network UDP token for ", destination)
		}
	}
	if err := p.shared.listeners.writeUDP(b, binding.packetInfo, p.client, binding.address); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *sharedRewritePacket) reserveReplyBinding(destination netip.AddrPort) (*sharedUDPRedirectBinding, error) {
	template, sourceMAC := p.clientState.replyTemplate(destination)
	if template == nil {
		return nil, E.New("shared-network UDP reply alias limit reached or base flow unavailable")
	}
	backend := p.shared.sharedBackendInstance()
	if backend == nil {
		return nil, E.New("shared-network eBPF backend is closed")
	}
	redirectAddress, flow, err := backend.ReserveUDPReplyFlow(template, destination, sourceMAC)
	if err != nil {
		return nil, err
	}
	_, binding, released := p.shared.sharedUDPClientTable.bind(
		p.client, p.clientState,
		ECommon.OriginalDestination{Destination: destination, SourceMAC: sourceMAC},
		redirectAddress, flow, time.Now(),
	)
	p.shared.releaseFlow(released)
	if binding == nil {
		return nil, E.New("shared-network UDP session closed or reply alias was rejected")
	}
	return binding, nil
}

func (p *sharedRewritePacket) Drop() {
}

func (p *sharedRewritePacket) LocalAddr() net.Addr {
	return p.lAddr
}

var _ C.UDPPacket = (*sharedRewritePacket)(nil)
