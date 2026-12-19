package dns

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/resolver"
	icontext "github.com/metacubex/mihomo/context"

	D "github.com/miekg/dns"
)

func withDNSAnswerPolicy(upstream resolver.Resolver, mapper *ResolverEnhancer, next, real handler) handler {
	return func(ctx *icontext.DNSContext, r *D.Msg) (*D.Msg, error) {
		policy, ok := resolver.DNSAnswerPolicyFromContext(ctx)
		if !ok {
			return next(ctx, r)
		}

		q := r.Question[0]
		selected := next
		switch q.Qtype {
		case D.TypeAAAA:
			// Protected clients may receive only a reachable synthetic IPv6
			// address, and only for a domain confirmed to be dual-stack.
			if policy.IPv6 != fakeip.UseFakeIP || !policy.IPv6Reachable || !mapper.ipv6 || !mapper.FakeIPEnabled() || mapper.fakeIPPool6 == nil || q.Qclass != D.ClassINET {
				return handleMsgWithEmptyAnswer(r), nil
			}
			// Query the configured resolver directly (including nameserver-policy),
			// not the hosts, fake-IP filter or destination bypass middleware. In
			// particular, a hosts entry alone is not evidence of upstream support.
			if !hasUpstreamAddress(ctx, upstream, q.Name, D.TypeA) || !hasUpstreamAddress(ctx, upstream, q.Name, D.TypeAAAA) {
				return handleMsgWithEmptyAnswer(r), nil
			}
			return fakeIPAnswer(ctx, r, &D.Msg{}, mapper.fakeIPPool6, mapper.fakeIPTTL), nil
		case D.TypeHTTPS, D.TypeSVCB, D.TypeANY:
			// Neither IPv6 hints nor opportunistic address discovery should bypass
			// the protected A/AAAA decision, even for real-IP profiles.
			return handleMsgWithEmptyAnswer(r), nil
		case D.TypeA:
			switch policy.Mode {
			case fakeip.UseFakeIP:
				if !mapper.FakeIPEnabled() || mapper.fakeIPPool == nil || q.Qclass != D.ClassINET {
					return handleMsgWithEmptyAnswer(r), nil
				}
				return fakeIPAnswer(ctx, r, &D.Msg{}, mapper.fakeIPPool, mapper.fakeIPTTL), nil
			case fakeip.UseRealIP:
				selected = real
			}
		}

		msg, err := selected(ctx, r)
		if err != nil {
			return nil, err
		}
		return stripProtectedRecords(msg), nil
	}
}

// hasUpstreamAddress verifies an actual address answer for the name (including
// CNAME chains). Address records for unrelated names in the response do not
// establish that the queried domain supports this address family.
func hasUpstreamAddress(ctx *icontext.DNSContext, upstream resolver.Resolver, name string, qtype uint16) bool {
	query := new(D.Msg)
	query.SetQuestion(name, qtype)
	msg, err := upstream.ExchangeContext(ctx, query)
	if err != nil || msg == nil || msg.Truncated || msg.Rcode != D.RcodeSuccess {
		return false
	}
	for range len(msg.Answer) {
		var target string
		for _, rr := range msg.Answer {
			hdr := rr.Header()
			if hdr.Class != D.ClassINET || !strings.EqualFold(hdr.Name, name) {
				continue
			}
			switch record := rr.(type) {
			case *D.A:
				if qtype == D.TypeA && record.A.To4() != nil {
					return true
				}
			case *D.AAAA:
				if ip, ok := netip.AddrFromSlice(record.AAAA); qtype == D.TypeAAAA && ok && ip.Is6() && !ip.Is4In6() {
					return true
				}
			case *D.CNAME:
				target = record.Target
			}
		}
		if target == "" {
			return false
		}
		name = target
	}
	return false
}

// stripProtectedRecords removes real IPv6 addresses and address hints from every
// section of ordinary replies without changing the upstream response or cache.
// The synthetic reply above is constructed separately and never enters this path.
func stripProtectedRecords(msg *D.Msg) *D.Msg {
	if msg == nil {
		return nil
	}
	blockedType := func(rrtype uint16) bool {
		return rrtype == D.TypeAAAA || rrtype == D.TypeSVCB || rrtype == D.TypeHTTPS
	}
	blocked := func(rr D.RR) bool {
		if sig, ok := rr.(*D.RRSIG); ok {
			return blockedType(sig.TypeCovered)
		}
		return blockedType(rr.Header().Rrtype)
	}
	if !slices.ContainsFunc(msg.Answer, blocked) && !slices.ContainsFunc(msg.Ns, blocked) && !slices.ContainsFunc(msg.Extra, blocked) {
		return msg
	}
	msg = msg.Copy()
	msg.Answer = slices.DeleteFunc(msg.Answer, blocked)
	msg.Ns = slices.DeleteFunc(msg.Ns, blocked)
	msg.Extra = slices.DeleteFunc(msg.Extra, blocked)
	msg.AuthenticatedData = false
	return msg
}
