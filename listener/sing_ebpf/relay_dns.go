//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"context"
	"net"
	"net/netip"

	"github.com/metacubex/mihomo/component/resolver"

	D "github.com/miekg/dns"
)

// relayTCPDNS relays a hijacked TCP DNS connection into mihomo's own resolver
// pipeline (the same pipeline behind dns.listen and the type: dns outbound).
func (i *Inbound) relayTCPDNS(ctx context.Context, conn net.Conn) {
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = conn.Close()
		close(closed)
	})
	defer func() {
		if !stop() {
			<-closed
		}
	}()
	if err := resolver.RelayDnsConn(ctx, conn, resolver.DefaultDnsReadTimeout); err != nil {
		i.udpWarnings.cleanup.warn(i.logWarn, "relay hijacked TCP DNS: ", err)
	}
}

// relayUDPDNS relays a hijacked UDP DNS query into mihomo's resolver pipeline
// and writes the reply back to the client through the client's data plane
// (cgroup redirect write-back or the TC reply socket).
func (i *Inbound) relayUDPDNS(ctx context.Context, data []byte, client netip.AddrPort, clientState *udpClientState, destination netip.AddrPort) {
	ctx, cancel := context.WithTimeout(ctx, resolver.DefaultDnsRelayTimeout)
	defer cancel()
	buff := make([]byte, resolver.SafeDnsPacketSize)
	reply, err := resolver.RelayDnsPacket(ctx, data, buff)
	if err != nil {
		i.udpWarnings.originalDestination.warn(i.logWarn, "relay hijacked UDP DNS: ", err)
		return
	}
	if err := i.writeUDPReply(client, clientState, destination, reply); err != nil {
		i.udpWarnings.cleanup.warn(i.logWarn, "write hijacked UDP DNS reply: ", err)
	}
}

// relaySharedUDPDNS relays a hijacked shared-network UDP DNS query and writes
// the reply back through the shared rewrite reply path.
func (s *sharedRewrite) relaySharedUDPDNS(ctx context.Context, data []byte, client netip.AddrPort, binding *sharedUDPRedirectBinding) {
	ctx, cancel := context.WithTimeout(ctx, resolver.DefaultDnsRelayTimeout)
	defer cancel()
	buff := make([]byte, resolver.SafeDnsPacketSize)
	reply, err := resolver.RelayDnsPacket(ctx, data, buff)
	if err != nil {
		s.udpWarnings.originalDestination.warn(s.inbound.logWarn, "relay hijacked shared UDP DNS: ", err)
		return
	}
	if err := s.listeners.writeUDP(reply, binding.packetInfo, client, binding.address); err != nil {
		s.udpWarnings.cleanup.warn(s.inbound.logWarn, "write hijacked shared UDP DNS reply: ", err)
	}
}

// Overload answers follow DNS framing and the client's advertised UDP size.
// Invalid packets and responses cannot be turned into query refusals.
// See liuran001/mihomo's relay_dns.go (GPL-3.0) for the REFUSED policy.
func refusedDNSReply(query []byte) ([]byte, bool) {
	var request D.Msg
	if err := request.Unpack(query); err != nil || request.Response {
		return nil, false
	}
	var reply D.Msg
	reply.SetRcode(&request, D.RcodeRefused)
	reply.RecursionAvailable = true
	// SetRcode echoes one question, which fits the minimum 512-byte DNS
	// payload even when the request contains multiple questions.
	packed, err := reply.Pack()
	return packed, err == nil
}
