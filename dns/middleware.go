package dns

import (
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/metacubex/mihomo/common/lru"
	"github.com/metacubex/mihomo/component/bypass"
	"github.com/metacubex/mihomo/component/fakeip"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	icontext "github.com/metacubex/mihomo/context"
	"github.com/metacubex/mihomo/log"

	D "github.com/miekg/dns"

	"go4.org/netipx"
)

type (
	handler    func(ctx *icontext.DNSContext, r *D.Msg) (*D.Msg, error)
	middleware func(next handler) handler
)

func withHosts(mapping *lru.LruCache[netip.Addr, string]) middleware {
	return func(next handler) handler {
		return func(ctx *icontext.DNSContext, r *D.Msg) (*D.Msg, error) {
			q := r.Question[0]

			if !isIPRequest(q) {
				return next(ctx, r)
			}

			host := strings.TrimRight(q.Name, ".")
			handleCName := func(resp *D.Msg, domain string) {
				rr := &D.CNAME{}
				rr.Hdr = D.RR_Header{Name: q.Name, Rrtype: D.TypeCNAME, Class: D.ClassINET, Ttl: 10}
				rr.Target = domain + "."
				resp.Answer = append([]D.RR{rr}, resp.Answer...)
			}
			record, ok := resolver.DefaultHosts.Search(host, q.Qtype != D.TypeA && q.Qtype != D.TypeAAAA)
			if !ok {
				if record != nil && record.IsDomain {
					// replace request domain
					newR := r.Copy()
					newR.Question[0].Name = record.Domain + "."
					resp, err := next(ctx, newR)
					if err == nil {
						resp.Id = r.Id
						resp.Question = r.Question
						handleCName(resp, record.Domain)
					}
					return resp, err
				}
				return next(ctx, r)
			}

			msg := r.Copy()
			handleIPs := func() {
				for _, ipAddr := range record.IPs {
					if ipAddr.Is4() && q.Qtype == D.TypeA {
						rr := &D.A{}
						rr.Hdr = D.RR_Header{Name: q.Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 10}
						rr.A = ipAddr.AsSlice()
						msg.Answer = append(msg.Answer, rr)
						if mapping != nil {
							mapping.SetWithExpire(ipAddr, host, time.Now().Add(time.Second*10))
						}
					} else if ipAddr.Is6() && q.Qtype == D.TypeAAAA {
						rr := &D.AAAA{}
						rr.Hdr = D.RR_Header{Name: q.Name, Rrtype: D.TypeAAAA, Class: D.ClassINET, Ttl: 10}
						rr.AAAA = ipAddr.AsSlice()
						msg.Answer = append(msg.Answer, rr)
						if mapping != nil {
							mapping.SetWithExpire(ipAddr, host, time.Now().Add(time.Second*10))
						}
					}
				}
			}

			switch q.Qtype {
			case D.TypeA:
				handleIPs()
			case D.TypeAAAA:
				handleIPs()
			case D.TypeCNAME:
				handleCName(msg, record.Domain)
			default:
				return next(ctx, r)
			}

			ctx.SetType(icontext.DNSTypeHost)
			msg.SetRcode(r, D.RcodeSuccess)
			msg.Authoritative = true
			msg.RecursionAvailable = true
			return msg, nil
		}
	}
}

func withMapping(mapping *lru.LruCache[netip.Addr, string]) middleware {
	return func(next handler) handler {
		return func(ctx *icontext.DNSContext, r *D.Msg) (*D.Msg, error) {
			q := r.Question[0]

			if !isIPRequest(q) {
				return next(ctx, r)
			}

			msg, err := next(ctx, r)
			if err != nil {
				return nil, err
			}

			host := strings.TrimRight(q.Name, ".")

			for _, ans := range msg.Answer {
				var ip netip.Addr
				var ttl uint32

				switch a := ans.(type) {
				case *D.A:
					ip, _ = netip.AddrFromSlice(a.A)
					ttl = a.Hdr.Ttl
				case *D.AAAA:
					ip, _ = netip.AddrFromSlice(a.AAAA)
					ttl = a.Hdr.Ttl
				default:
					continue
				}
				if !ip.IsValid() {
					continue
				}
				if !ip.IsGlobalUnicast() {
					continue
				}
				ip = ip.Unmap()

				if ttl < 1 {
					ttl = 1
				}

				mapping.SetWithExpire(ip, host, time.Now().Add(time.Second*time.Duration(ttl)))
			}

			return msg, nil
		}
	}
}

func withFakeIP(skipper *fakeip.Skipper, fakePool *fakeip.Pool, fakePool6 *fakeip.Pool, fakeIPTTL int) middleware {
	return func(next handler) handler {
		return func(ctx *icontext.DNSContext, r *D.Msg) (*D.Msg, error) {
			q := r.Question[0]

			host := strings.TrimRight(q.Name, ".")
			if skipper.ShouldSkipped(host) {
				return next(ctx, r)
			}

			// When any transparent inbound (eBPF, TUN) has an active bypass
			// CIDR policy, resolve the real address first and keep it real if
			// it falls inside the bypass set, so the kernel-level bypass can
			// engage (matching sing-box). Note: this must run even when the
			// host already has a fake mapping — the mapping may have been
			// created before the bypass set existed, so a fake answer would
			// keep the domain inside the TUN forever.
			if q.Qtype == D.TypeA || q.Qtype == D.TypeAAAA {
				if bypassSet := bypass.Global().Snapshot(); bypassSet != nil {
					if realMsg, err := next(ctx, r); err == nil && realMsg != nil {
						if realMsgContainsBypass(realMsg, bypassSet) {
							return realMsg, nil
						}
					}
				}
			}

			var pool *fakeip.Pool
			switch q.Qtype {
			case D.TypeA:
				pool = fakePool
			case D.TypeAAAA:
				pool = fakePool6
			case D.TypeSVCB, D.TypeHTTPS:
				return handleMsgWithEmptyAnswer(r), nil
			default:
				return next(ctx, r)
			}
			if pool == nil {
				return handleMsgWithEmptyAnswer(r), nil
			}
			return fakeIPAnswer(ctx, r, r.Copy(), pool, fakeIPTTL), nil
		}
	}
}

// fakeIPAnswer constructs a single synthetic address using the same enhancer
// pool and TTL for both the default path and opted-in DNS answer policies.
func fakeIPAnswer(ctx *icontext.DNSContext, r, msg *D.Msg, pool *fakeip.Pool, fakeIPTTL int) *D.Msg {
	q := r.Question[0]
	ip := pool.Lookup(strings.TrimRight(q.Name, "."))
	hdr := D.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: D.ClassINET, Ttl: dnsDefaultTTL}
	var rr D.RR
	if q.Qtype == D.TypeA {
		rr = &D.A{Hdr: hdr, A: ip.AsSlice()}
	} else {
		rr = &D.AAAA{Hdr: hdr, AAAA: ip.AsSlice()}
	}
	msg.Answer = []D.RR{rr}

	ctx.SetType(icontext.DNSTypeFakeIP)
	setMsgTTL(msg, uint32(fakeIPTTL))
	msg.SetRcode(r, D.RcodeSuccess)
	msg.Authoritative = true
	msg.RecursionAvailable = true

	return msg
}

// realMsgContainsBypass reports whether a resolved DNS answer contains an
// address inside the bypass set.
func realMsgContainsBypass(msg *D.Msg, set *netipx.IPSet) bool {
	for _, answer := range msg.Answer {
		var addr netip.Addr
		switch rr := answer.(type) {
		case *D.A:
			if len(rr.A) == net.IPv4len {
				addr = netip.AddrFrom4([4]byte(rr.A))
			}
		case *D.AAAA:
			if len(rr.AAAA) == net.IPv6len {
				addr = netip.AddrFrom16([16]byte(rr.AAAA))
			}
		}
		addr = addr.Unmap()
		if addr.IsValid() && set.Contains(addr) {
			return true
		}
	}
	return false
}

func withResolver(resolver resolver.Resolver, ipv6 bool) handler {
	return func(ctx *icontext.DNSContext, r *D.Msg) (*D.Msg, error) {
		ctx.SetType(icontext.DNSTypeRaw)

		q := r.Question[0]

		// return a empty AAAA msg when ipv6 disabled
		if !ipv6 && q.Qtype == D.TypeAAAA {
			return handleMsgWithEmptyAnswer(r), nil
		}

		msg, err := resolver.ExchangeContext(ctx, r)
		if err != nil {
			log.Debugln("[DNS Server] Exchange %s failed: %v", q.String(), err)
			return msg, err
		}
		msg.SetRcode(r, msg.Rcode)
		msg.Authoritative = true

		return msg, nil
	}
}

func newHandler(resolver resolver.Resolver, mapper *ResolverEnhancer) handler {
	real := withResolver(resolver, mapper.ipv6)
	fakeEnabled := mapper.FakeIPEnabled()
	if mapper.mode != C.DNSNormal && !(fakeEnabled && mapper.fakeIPDisableMapping) {
		real = withMapping(mapper.mapping)(real)
	}

	h := real
	if fakeEnabled {
		h = withFakeIP(mapper.fakeIPSkipper, mapper.fakeIPPool, mapper.fakeIPPool6, mapper.fakeIPTTL)(h)
	}
	if mapper.useHosts {
		h = withHosts(mapper.mapping)(h)
		if fakeEnabled {
			real = withHosts(mapper.mapping)(real)
		} else {
			real = h
		}
	}

	return withDNSAnswerPolicy(resolver, mapper, h, real)
}
