//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	ECommon "github.com/CHIZI-0618/sing-ebpf"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	LC "github.com/metacubex/mihomo/listener/config"

	E "github.com/metacubex/sing/common/exceptions"
)

const (
	dnsIPv6Off    = "off"
	dnsIPv6FakeIP = "fake-ip"
)

type dnsSourcePolicy struct {
	prefix netip.Prefix
	answer resolver.DNSAnswerPolicy
}

type dnsAnswerPolicies struct {
	local, shared resolver.DNSAnswerPolicy
	sources       []dnsSourcePolicy
}

// ValidateDNSAnswerPolicies checks enabled scopes without creating kernel resources.
func ValidateDNSAnswerPolicies(options LC.EBPF) error {
	if options.Local.DNSIPv6 == "" && options.Shared.DNSIPv6 == "" && len(options.Shared.DNSSourcePolicy) == 0 {
		return nil
	}
	local, shared, err := normalizeEnablement(options.Local.Enable, options.Shared.Enable)
	if err != nil {
		return err
	}
	_, err = normalizeDNSAnswerPolicies(options, normalizedDataPlanes{localEnabled: local, sharedEnabled: shared})
	return err
}

func normalizeDNSAnswerPolicies(options LC.EBPF, selection normalizedDataPlanes) (dnsAnswerPolicies, error) {
	var result dnsAnswerPolicies
	if selection.localEnabled {
		if err := validateDNSIPv6("local.dns-ipv6", options.Local.DNSIPv6, true); err != nil {
			return result, err
		}
		result.local.IPv6 = options.Local.DNSIPv6
	}
	if !selection.sharedEnabled {
		return result, nil
	}
	if err := validateDNSIPv6("shared.dns-ipv6", options.Shared.DNSIPv6, true); err != nil {
		return result, err
	}
	result.shared.IPv6 = options.Shared.DNSIPv6
	if len(options.Shared.DNSSourcePolicy) == 0 {
		return result, nil
	}
	seen := make(map[netip.Prefix]resolver.DNSAnswerPolicy, len(options.Shared.DNSSourcePolicy))
	for _, rule := range options.Shared.DNSSourcePolicy {
		if rule.Mode != "real-ip" && rule.Mode != "fake-ip" {
			return result, E.New("shared.dns-source-policy mode must be real-ip or fake-ip: ", rule.Mode)
		}
		if err := validateDNSIPv6("shared.dns-source-policy ipv6", rule.IPv6, false); err != nil {
			return result, err
		}
		if len(rule.SourceCIDR) == 0 {
			return result, E.New("shared.dns-source-policy source-cidr must not be empty")
		}
		answer := resolver.DNSAnswerPolicy{Mode: rule.Mode, IPv6: rule.IPv6}
		for _, text := range rule.SourceCIDR {
			prefix, err := netip.ParsePrefix(text)
			if err != nil {
				return result, E.Cause(err, "invalid shared.dns-source-policy source-cidr: ", text)
			}
			prefix = prefix.Masked()
			if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			if previous, exists := seen[prefix]; exists {
				if previous != answer {
					return result, E.New("conflicting shared.dns-source-policy for ", prefix)
				}
				continue
			}
			seen[prefix] = answer
			result.sources = append(result.sources, dnsSourcePolicy{prefix: prefix, answer: answer})
		}
	}
	sort.Slice(result.sources, func(left, right int) bool {
		return result.sources[left].prefix.Bits() > result.sources[right].prefix.Bits()
	})
	return result, nil
}

func validateDNSIPv6(name, value string, optional bool) error {
	if value == dnsIPv6Off || value == dnsIPv6FakeIP || optional && value == "" {
		return nil
	}
	return E.New(name, " must be off or fake-ip: ", value)
}

func (p dnsAnswerPolicies) selectPolicy(shared bool, source netip.Addr) resolver.DNSAnswerPolicy {
	if !shared {
		return p.local
	}
	source = source.Unmap().WithZone("")
	for _, rule := range p.sources {
		if rule.prefix.Contains(source) {
			return rule.answer
		}
	}
	return p.shared
}

// TCP DNS connections may outlive a network change. The resolver evaluates
// the readiness function per query instead of pinning it at accept time.
func dnsAnswerContext(ctx context.Context, answer resolver.DNSAnswerPolicy, ipv6Ready func() bool) context.Context {
	if answer.IPv6 == dnsIPv6FakeIP {
		return resolver.WithDNSAnswerPolicyFromFunc(ctx, func() resolver.DNSAnswerPolicy {
			current := answer
			current.IPv6Reachable = ipv6Ready()
			return current
		})
	}
	if answer.Mode != "" || answer.IPv6 != "" {
		return resolver.WithDNSAnswerPolicy(ctx, answer)
	}
	return ctx
}

func (i *Inbound) tcDNSMode(path uint8) (string, bool) {
	switch path {
	case ECommon.TCPathDelivery:
		return i.localDNSMode, i.localTCEnabled()
	case ECommon.TCPathShared:
		return i.sharedDNSMode, i.sharedSocketAssignEnabled()
	default:
		return "", false
	}
}

func (i *Inbound) cgroupDNSContext() context.Context {
	return dnsAnswerContext(context.Background(), i.dnsAnswerPolicies.local, func() bool {
		if !i.localIPv6 || !i.redirectIPv6Prefix.IsValid() || !i.fakeIPIPv6Prefix.IsValid() {
			return false
		}
		backend := i.cgroupBackendInstance()
		if backend == nil || backend.RequiresRebuild() || backend.IsClosed() {
			return false
		}
		// AttachModes reports effective hooks, unlike the requested IPv6 flag.
		return cgroupDNSIPv6Attached(backend.AttachModes(), i.enableUDP) && i.dnsIPv6Route.available()
	})
}

func cgroupDNSIPv6Attached(modes map[string]string, udp bool) bool {
	return modes["sb_ebpf_conn6"] != "" && (!udp || modes["sb_ebpf_udp6"] != "" && modes["sb_ebpf_urcv6"] != "")
}

func (i *Inbound) tcDNSContext(path uint8, interfaceIndex uint32, source netip.Addr) context.Context {
	shared := path == ECommon.TCPathShared
	return dnsAnswerContext(context.Background(), i.dnsAnswerPolicies.selectPolicy(shared, source), func() bool {
		if !(shared && i.sharedIPv6 || !shared && i.localIPv6) || !i.fakeIPIPv6Prefix.IsValid() {
			return false
		}
		return i.tcDNSIPv6Attached(shared, interfaceIndex) && i.dnsIPv6Route.available()
	})
}

func (i *Inbound) tcDNSIPv6Attached(shared bool, interfaceIndex uint32) bool {
	i.tcDataPlaneAccess.RLock()
	defer i.tcDataPlaneAccess.RUnlock()
	if i.tcDataPlane == nil {
		return false
	}
	backend := i.tcDataPlane.Backend()
	if backend == nil || backend.RequiresRebuild() || backend.IsClosed() {
		return false
	}
	return dnsInterfaceAttached(i.tcDataPlane.AttachmentDiagnostics(), shared, interfaceIndex) && dnsInterfaceUp(interfaceIndex)
}

func (s *sharedRewrite) dnsContext(source netip.Addr, interfaceIndex uint32) context.Context {
	i := s.inbound
	return dnsAnswerContext(context.Background(), i.dnsAnswerPolicies.selectPolicy(true, source), func() bool {
		if !i.sharedIPv6 || !i.redirectIPv6Prefix.IsValid() || !i.fakeIPIPv6Prefix.IsValid() {
			return false
		}
		dataPlane := s.dataPlaneInstance()
		if dataPlane == nil {
			return false
		}
		if state := dataPlane.State(); !state.Enabled || state.RequiresRebuild {
			return false
		}
		return dnsInterfaceAttached(dataPlane.AttachmentDiagnostics(), true, interfaceIndex) &&
			dnsInterfaceUp(interfaceIndex) && i.dnsIPv6Route.available()
	})
}

func dnsInterfaceAttached(attachments []ECommon.AttachmentInfo, shared bool, interfaceIndex uint32) bool {
	if interfaceIndex == 0 {
		return false
	}
	for _, attachment := range attachments {
		if uint32(attachment.InterfaceIndex) != interfaceIndex || attachment.Mechanism == "" {
			continue
		}
		if attachment.Role == "local+shared" || shared && attachment.Role == "shared" || !shared && attachment.Role == "local" {
			return true
		}
	}
	return false
}

func dnsInterfaceUp(index uint32) bool {
	link, err := net.InterfaceByIndex(int(index))
	return err == nil && link.Flags&net.FlagUp != 0
}

// Share a short-lived route result between UDP queries and persistent TCP
// connections. A UDP connect to a literal address sends no payload and only
// establishes kernel route/source availability, not Internet reachability.
// Neither a configured IPv6 flag nor an IPv6 listener is evidence of egress.
type dnsIPv6RouteCache struct {
	access     sync.Mutex
	generation atomic.Uint64
	probed     uint64
	expires    time.Time
	ready      bool
}

func (c *dnsIPv6RouteCache) available() bool {
	c.access.Lock()
	defer c.access.Unlock()
	generation := c.generation.Load()
	if generation == c.probed && time.Now().Before(c.expires) {
		return c.ready
	}
	c.ready = probeDNSIPv6Route()
	c.probed = generation
	c.expires = time.Now().Add(2 * time.Second)
	return c.ready && generation == c.generation.Load()
}

func probeDNSIPv6Route() bool {
	d := net.Dialer{Timeout: time.Second, Control: dialer.ApplySocketProtect}
	conn, err := d.Dial("udp6", "[2606:4700:4700::1111]:443")
	if err != nil {
		return false
	}
	defer conn.Close()
	source, ok := conn.LocalAddr().(*net.UDPAddr)
	return ok && dnsIPv6SourceUsable(source.AddrPort().Addr())
}

func dnsIPv6SourceUsable(source netip.Addr) bool {
	return source.Is6() && !source.Is4In6() && source.IsGlobalUnicast() && !source.IsPrivate()
}
