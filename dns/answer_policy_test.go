package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/bypass"
	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type answerPolicyClient func(*D.Msg) (*D.Msg, error)

func (c answerPolicyClient) ExchangeContext(_ context.Context, m *D.Msg) (*D.Msg, error) {
	return c(m)
}
func (c answerPolicyClient) Address() string  { return "test-resolver" }
func (c answerPolicyClient) ResetConnection() {}

func policyAddress(name string, addr netip.Addr) D.RR {
	hdr := D.RR_Header{Name: name, Class: D.ClassINET, Ttl: 60}
	if addr.Is4() {
		hdr.Rrtype = D.TypeA
		return &D.A{Hdr: hdr, A: addr.AsSlice()}
	}
	hdr.Rrtype = D.TypeAAAA
	return &D.AAAA{Hdr: hdr, AAAA: addr.AsSlice()}
}

func policyUpstream(v4, v6 string) answerPolicyClient {
	return func(q *D.Msg) (*D.Msg, error) {
		m := new(D.Msg).SetReply(q)
		var addr string
		switch q.Question[0].Qtype {
		case D.TypeA:
			addr = v4
		case D.TypeAAAA:
			addr = v6
		}
		if addr != "" {
			m.Answer = []D.RR{policyAddress(q.Question[0].Name, netip.MustParseAddr(addr))}
		}
		return m, nil
	}
}

func policyPool(t *testing.T, prefix string) *fakeip.Pool {
	t.Helper()
	p, err := fakeip.New(fakeip.Options{IPNet: netip.MustParsePrefix(prefix), Size: 32})
	require.NoError(t, err)
	return p
}

func policyConfig(t *testing.T) EnhancerConfig {
	t.Helper()
	return EnhancerConfig{
		IPv6:          true,
		EnhancedMode:  C.DNSFakeIP,
		FakeIPPool:    policyPool(t, "198.18.0.0/24"),
		FakeIPPool6:   policyPool(t, "fc00::/120"),
		FakeIPSkipper: &fakeip.Skipper{},
		FakeIPTTL:     10,
	}
}

func policyService(t *testing.T, upstream *Resolver, cfg EnhancerConfig) *Service {
	t.Helper()
	v4, v6 := resolver.EBFPFakeIPRanges.Get()
	t.Cleanup(func() { resolver.EBFPFakeIPRanges.Set(v4, v6) })
	return NewService(upstream, NewEnhancer(cfg))
}

func policyQuery(t *testing.T, s *Service, ctx context.Context, name string, qtype uint16) *D.Msg {
	t.Helper()
	msg, err := s.ServeMsg(ctx, new(D.Msg).SetQuestion(name, qtype))
	require.NoError(t, err)
	require.NotNil(t, msg)
	require.Equal(t, D.RcodeSuccess, msg.Rcode)
	return msg
}

func requireFakeAddress(t *testing.T, msg *D.Msg, pool *fakeip.Pool, name string) {
	t.Helper()
	require.Len(t, msg.Answer, 1)
	ips := msgToIP(msg)
	require.Len(t, ips, 1)
	require.True(t, pool.IPNet().Contains(ips[0]), "got real address %s", ips[0])
	host, found := pool.LookBack(ips[0])
	require.True(t, found)
	require.Equal(t, name, host)
}

func TestDNSAnswerPolicyIPv6(t *testing.T) {
	const name = "dual.test."
	for _, tc := range []struct {
		name           string
		v4, v6         string
		ipv6Off        bool
		unreachable    bool
		globalDisabled bool
		missingPool    bool
		wantFake       bool
	}{
		{name: "dual-stack", v4: "192.0.2.10", v6: "2001:db8::10", wantFake: true},
		{name: "v4-only", v4: "192.0.2.10"},
		{name: "v6-only", v6: "2001:db8::10"},
		{name: "mapped-AAAA", v4: "192.0.2.10", v6: "::ffff:192.0.2.10"},
		{name: "off", v4: "192.0.2.10", v6: "2001:db8::10", ipv6Off: true},
		{name: "no-route", v4: "192.0.2.10", v6: "2001:db8::10", unreachable: true},
		{name: "dns-ipv6-disabled", v4: "192.0.2.10", v6: "2001:db8::10", globalDisabled: true},
		{name: "no-pool", v4: "192.0.2.10", v6: "2001:db8::10", missingPool: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := policyConfig(t)
			cfg.IPv6 = !tc.globalDisabled
			if tc.missingPool {
				cfg.FakeIPPool6 = nil
			}
			s := policyService(t, NewResolverFromClient(policyUpstream(tc.v4, tc.v6)), cfg)
			policy := resolver.DNSAnswerPolicy{Mode: fakeip.UseRealIP, IPv6: fakeip.UseFakeIP, IPv6Reachable: !tc.unreachable}
			if tc.ipv6Off {
				policy.IPv6 = "off"
			}
			msg := policyQuery(t, s, resolver.WithDNSAnswerPolicy(context.Background(), policy), name, D.TypeAAAA)
			if tc.wantFake {
				requireFakeAddress(t, msg, cfg.FakeIPPool6, "dual.test")
			} else {
				require.Empty(t, msg.Answer)
				require.Empty(t, msg.Ns)
				require.Empty(t, msg.Extra)
			}
		})
	}
}

func TestDNSAnswerPolicyProbeNameserverPolicy(t *testing.T) {
	const name = "alias.test."
	// The default server has only an IPv4 answer. Only nameserver-policy can
	// demonstrate dual-stack support, and its answers end in a CNAME.
	upstream := NewResolverFromClient(policyUpstream("192.0.2.9", ""))
	policyClient := answerPolicyClient(func(q *D.Msg) (*D.Msg, error) {
		question := q.Question[0]
		m := new(D.Msg).SetReply(q)
		ip := netip.MustParseAddr("192.0.2.10")
		if question.Qtype == D.TypeAAAA {
			ip = netip.MustParseAddr("2001:db8::10")
		}
		m.Answer = []D.RR{
			&D.CNAME{Hdr: D.RR_Header{Name: question.Name, Class: D.ClassINET, Rrtype: D.TypeCNAME, Ttl: 60}, Target: "target.test."},
			policyAddress("target.test.", ip),
		}
		return m, nil
	})
	matches := trie.New[[]dnsClient]()
	require.NoError(t, matches.Insert("alias.test", []dnsClient{policyClient}))
	upstream.policy = []dnsPolicy{domainTriePolicy{DomainTrie: matches}}
	cfg := policyConfig(t)
	s := policyService(t, upstream, cfg)
	policy := resolver.WithDNSAnswerPolicy(context.Background(), resolver.DNSAnswerPolicy{IPv6: fakeip.UseFakeIP, IPv6Reachable: true})
	requireFakeAddress(t, policyQuery(t, s, policy, name, D.TypeAAAA), cfg.FakeIPPool6, "alias.test")
}

func TestDNSAnswerPolicyProbeFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		probe answerPolicyClient
	}{
		{"query-error", func(q *D.Msg) (*D.Msg, error) {
			if q.Question[0].Qtype == D.TypeAAAA {
				return nil, errors.New("upstream failure")
			}
			return policyUpstream("192.0.2.10", "")(q)
		}},
		{"unrelated-AAAA", func(q *D.Msg) (*D.Msg, error) {
			m, _ := policyUpstream("192.0.2.10", "2001:db8::10")(q)
			if q.Question[0].Qtype == D.TypeAAAA {
				m.Answer[0].Header().Name = "other.test."
			}
			return m, nil
		}},
		{"truncated-AAAA", func(q *D.Msg) (*D.Msg, error) {
			m, _ := policyUpstream("192.0.2.10", "2001:db8::10")(q)
			m.Truncated = q.Question[0].Qtype == D.TypeAAAA
			return m, nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := policyService(t, NewResolverFromClient(tc.probe), policyConfig(t))
			ctx := resolver.WithDNSAnswerPolicy(context.Background(), resolver.DNSAnswerPolicy{IPv6: fakeip.UseFakeIP, IPv6Reachable: true})
			require.Empty(t, policyQuery(t, s, ctx, "probe.test.", D.TypeAAAA).Answer)
		})
	}
}

func TestDNSAnswerPolicyOverridesFilterBypassAndHosts(t *testing.T) {
	const real4 = "192.0.2.10"
	const real6 = "2001:db8::10"
	const host = "override.test."
	oldHosts := resolver.DefaultHosts
	resolver.DefaultHosts = resolver.NewHosts(trie.New[resolver.HostValue]())
	t.Cleanup(func() { resolver.DefaultHosts = oldHosts })
	record, err := resolver.NewHostValue([]string{"192.0.2.20", "2001:db8::20"})
	require.NoError(t, err)
	require.NoError(t, resolver.DefaultHosts.Insert("override.test", record))

	for _, tc := range []struct {
		name    string
		bypass  bool
		filter  bool
		useHost bool
		want6   string
	}{
		{name: "bypassed", bypass: true, want6: real6},
		{name: "filtered", filter: true, want6: real6},
		{name: "hosts", useHost: true, want6: "2001:db8::20"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.bypass {
				pub := bypass.Global().Register("test-policy")
				pub.Publish([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")})
				t.Cleanup(pub.Close)
			}
			cfg := policyConfig(t)
			if tc.filter {
				cfg.FakeIPSkipper = &fakeip.Skipper{Mode: C.FilterWhiteList}
			}
			cfg.UseHosts = tc.useHost
			s := policyService(t, NewResolverFromClient(policyUpstream(real4, real6)), cfg)
			plain := policyQuery(t, s, context.Background(), host, D.TypeAAAA)
			require.Equal(t, []netip.Addr{netip.MustParseAddr(tc.want6)}, msgToIP(plain))
			ctx := resolver.WithDNSAnswerPolicy(context.Background(), resolver.DNSAnswerPolicy{Mode: fakeip.UseFakeIP, IPv6: fakeip.UseFakeIP, IPv6Reachable: true})
			requireFakeAddress(t, policyQuery(t, s, ctx, host, D.TypeA), cfg.FakeIPPool, "override.test")
			requireFakeAddress(t, policyQuery(t, s, ctx, host, D.TypeAAAA), cfg.FakeIPPool6, "override.test")
		})
	}
	cfg := policyConfig(t)
	cfg.UseHosts = true
	s := policyService(t, NewResolverFromClient(policyUpstream("", "")), cfg)
	ctx := resolver.WithDNSAnswerPolicy(context.Background(), resolver.DNSAnswerPolicy{IPv6: fakeip.UseFakeIP, IPv6Reachable: true})
	require.Empty(t, policyQuery(t, s, ctx, host, D.TypeAAAA).Answer)
}

func TestDNSAnswerPolicyIPv4AndLegacy(t *testing.T) {
	const name = "profile.test."
	cfg := policyConfig(t)
	s := policyService(t, NewResolverFromClient(policyUpstream("192.0.2.10", "")), cfg)
	fake := resolver.WithDNSAnswerPolicy(context.Background(), resolver.DNSAnswerPolicy{Mode: fakeip.UseFakeIP, IPv6: "off"})
	real := resolver.WithDNSAnswerPolicy(context.Background(), resolver.DNSAnswerPolicy{Mode: fakeip.UseRealIP, IPv6: "off"})
	requireFakeAddress(t, policyQuery(t, s, fake, name, D.TypeA), cfg.FakeIPPool, "profile.test")
	require.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.10")}, msgToIP(policyQuery(t, s, real, name, D.TypeA)))
	// The real-IP query cannot alter the enhancement used by other clients.
	requireFakeAddress(t, policyQuery(t, s, context.Background(), name, D.TypeA), cfg.FakeIPPool, "profile.test")
	requireFakeAddress(t, policyQuery(t, s, context.Background(), name, D.TypeAAAA), cfg.FakeIPPool6, "profile.test")
	require.Empty(t, policyQuery(t, s, fake, name, D.TypeAAAA).Answer)

	cfg.FakeIPPool = nil
	s = policyService(t, NewResolverFromClient(policyUpstream("192.0.2.10", "")), cfg)
	require.Empty(t, policyQuery(t, s, fake, name, D.TypeA).Answer)
}

func TestDNSAnswerPolicyStripsAddressHintsWithoutChangingCache(t *testing.T) {
	const name = "hints.test."
	upstream := NewResolverFromClient(answerPolicyClient(func(q *D.Msg) (*D.Msg, error) {
		hint := &D.HTTPS{SVCB: D.SVCB{Hdr: D.RR_Header{Name: name, Class: D.ClassINET, Rrtype: D.TypeHTTPS, Ttl: 60}, Priority: 1, Target: ".", Value: []D.SVCBKeyValue{&D.SVCBIPv6Hint{Hint: []net.IP{net.ParseIP("2001:db8::10")}}}}}
		addr := policyAddress(name, netip.MustParseAddr("2001:db8::10"))
		m := new(D.Msg).SetReply(q)
		m.Answer = []D.RR{&D.TXT{Hdr: D.RR_Header{Name: name, Class: D.ClassINET, Rrtype: D.TypeTXT, Ttl: 60}, Txt: []string{"ok"}}, addr, hint}
		m.Ns = []D.RR{addr}
		m.Extra = []D.RR{addr, hint}
		return m, nil
	}))
	cfg := policyConfig(t)
	cfg.FakeIPSkipper = &fakeip.Skipper{Mode: C.FilterWhiteList}
	s := policyService(t, upstream, cfg)
	ctx := resolver.WithDNSAnswerPolicy(context.Background(), resolver.DNSAnswerPolicy{Mode: fakeip.UseRealIP, IPv6: "off"})
	for _, qtype := range []uint16{D.TypeHTTPS, D.TypeSVCB, D.TypeANY} {
		msg := policyQuery(t, s, ctx, name, qtype)
		require.Empty(t, msg.Answer)
		require.Empty(t, msg.Extra)
	}
	plain := policyQuery(t, s, context.Background(), name, D.TypeTXT)
	require.Len(t, plain.Answer, 3)
	require.Len(t, plain.Ns, 1)
	require.Len(t, plain.Extra, 2)
	msg := policyQuery(t, s, ctx, name, D.TypeTXT)
	require.Len(t, msg.Answer, 1)
	require.IsType(t, &D.TXT{}, msg.Answer[0])
	require.Empty(t, msg.Ns)
	require.Empty(t, msg.Extra)
	plain = policyQuery(t, s, context.Background(), name, D.TypeTXT)
	require.Len(t, plain.Answer, 3)
	require.Len(t, plain.Ns, 1)
	require.Len(t, plain.Extra, 2)
}

func TestDNSAnswerPolicyPersistentContext(t *testing.T) {
	cfg := policyConfig(t)
	s := policyService(t, NewResolverFromClient(policyUpstream("192.0.2.10", "2001:db8::10")), cfg)
	reachable := true
	ctx := resolver.WithDNSAnswerPolicyFromFunc(context.Background(), func() resolver.DNSAnswerPolicy {
		return resolver.DNSAnswerPolicy{IPv6: fakeip.UseFakeIP, IPv6Reachable: reachable}
	})
	requireFakeAddress(t, policyQuery(t, s, ctx, "persistent.test.", D.TypeAAAA), cfg.FakeIPPool6, "persistent.test")
	reachable = false
	require.Empty(t, policyQuery(t, s, ctx, "persistent.test.", D.TypeAAAA).Answer)
}
