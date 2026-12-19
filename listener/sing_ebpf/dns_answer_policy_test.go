//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	ECommon "github.com/CHIZI-0618/sing-ebpf"
	"github.com/metacubex/mihomo/component/resolver"
	LC "github.com/metacubex/mihomo/listener/config"
)

func TestDNSSourcePolicyMostSpecificWithinScope(t *testing.T) {
	options := LC.EBPF{
		Local: LC.EBPFLocal{DNSIPv6: "fake-ip"},
		Shared: LC.EBPFShared{
			DNSIPv6: "off",
			DNSSourcePolicy: []LC.EBPFDNSSourcePolicy{
				{SourceCIDR: []string{"192.0.2.10/24", "2001:db8::/32"}, Mode: "fake-ip", IPv6: "fake-ip"},
				{SourceCIDR: []string{"2001:db8:ab::/48", "::ffff:192.0.2.128/121"}, Mode: "real-ip", IPv6: "off"},
				{SourceCIDR: []string{"192.0.2.129/25"}, Mode: "real-ip", IPv6: "off"},
			},
		},
	}
	policies, err := normalizeDNSAnswerPolicies(options, normalizedDataPlanes{localEnabled: true, sharedEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		source, mode, ipv6 string
		shared             bool
	}{
		{source: "192.0.2.130", ipv6: "fake-ip"},
		{source: "192.0.2.1", mode: "fake-ip", ipv6: "fake-ip", shared: true},
		{source: "192.0.2.130", mode: "real-ip", ipv6: "off", shared: true},
		{source: "::ffff:192.0.2.130", mode: "real-ip", ipv6: "off", shared: true},
		{source: "2001:db8:ab::2%lan", mode: "real-ip", ipv6: "off", shared: true},
		{source: "2001:db8:ff::1", mode: "fake-ip", ipv6: "fake-ip", shared: true},
		{source: "198.51.100.1", ipv6: "off", shared: true},
	} {
		got := policies.selectPolicy(test.shared, netip.MustParseAddr(test.source))
		if got.Mode != test.mode || got.IPv6 != test.ipv6 {
			t.Errorf("shared=%t source=%s: got %#v, want mode=%q ipv6=%q", test.shared, test.source, got, test.mode, test.ipv6)
		}
	}
}

func TestDNSAnswerPolicyValidation(t *testing.T) {
	for _, test := range []struct {
		name, localIPv6, sharedIPv6 string
		rules                       []LC.EBPFDNSSourcePolicy
		wantErr                     string
	}{
		{name: "local default", localIPv6: "real-ip", wantErr: "local.dns-ipv6"},
		{name: "shared default", sharedIPv6: "real-ip", wantErr: "shared.dns-ipv6"},
		{name: "invalid prefix", rules: []LC.EBPFDNSSourcePolicy{{SourceCIDR: []string{"192.0.2.1"}, Mode: "real-ip", IPv6: "off"}}, wantErr: "source-cidr"},
		{name: "missing prefixes", rules: []LC.EBPFDNSSourcePolicy{{Mode: "real-ip", IPv6: "off"}}, wantErr: "source-cidr"},
		{name: "missing mode", rules: []LC.EBPFDNSSourcePolicy{{SourceCIDR: []string{"192.0.2.0/24"}, IPv6: "off"}}, wantErr: "mode"},
		{name: "missing IPv6 rule", rules: []LC.EBPFDNSSourcePolicy{{SourceCIDR: []string{"192.0.2.0/24"}, Mode: "real-ip"}}, wantErr: "ipv6"},
		{
			name: "conflicting masked mapped prefix",
			rules: []LC.EBPFDNSSourcePolicy{
				{SourceCIDR: []string{"192.0.2.1/24"}, Mode: "fake-ip", IPv6: "off"},
				{SourceCIDR: []string{"::ffff:192.0.2.7/120"}, Mode: "fake-ip", IPv6: "fake-ip"},
			},
			wantErr: "conflicting shared.dns-source-policy",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateDNSAnswerPolicies(LC.EBPF{
				Local:  LC.EBPFLocal{Enable: boolPtr(true), DNSIPv6: test.localIPv6},
				Shared: LC.EBPFShared{Enable: boolPtr(true), DNSIPv6: test.sharedIPv6, DNSSourcePolicy: test.rules},
			})
			if err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("got %v; want %q error", err, test.wantErr)
			}
		})
	}
	if err := ValidateDNSAnswerPolicies(LC.EBPF{
		Local:  LC.EBPFLocal{Enable: boolPtr(false), DNSIPv6: "disabled template"},
		Shared: LC.EBPFShared{Enable: boolPtr(true), DNSIPv6: "off"},
	}); err != nil {
		t.Fatalf("disabled local config rejected: %v", err)
	}
	if err := ValidateDNSAnswerPolicies(LC.EBPF{
		Local:  LC.EBPFLocal{Enable: boolPtr(true), DNSIPv6: "off"},
		Shared: LC.EBPFShared{Enable: boolPtr(false), DNSSourcePolicy: []LC.EBPFDNSSourcePolicy{{SourceCIDR: []string{"disabled template"}}}},
	}); err != nil {
		t.Fatalf("disabled shared config rejected: %v", err)
	}
}

func TestDNSAnswerContextRechecksReadiness(t *testing.T) {
	ready := false
	ctx := dnsAnswerContext(context.Background(), resolver.DNSAnswerPolicy{Mode: "real-ip", IPv6: "fake-ip"}, func() bool { return ready })
	for _, ready = range []bool{false, true, false} {
		policy, ok := resolver.DNSAnswerPolicyFromContext(ctx)
		if !ok || policy.Mode != "real-ip" || policy.IPv6 != "fake-ip" || policy.IPv6Reachable != ready {
			t.Fatalf("IPv6 ready=%t resulted in %v, %t", ready, policy, ok)
		}
	}
	if _, ok := resolver.DNSAnswerPolicyFromContext((&Inbound{}).cgroupDNSContext()); ok {
		t.Fatal("an unconfigured inbound must not override normal answers")
	}
}

func TestDNSIPv6AttachmentRequiresMatchingDataPlane(t *testing.T) {
	attachments := []ECommon.AttachmentInfo{
		{InterfaceIndex: 4, Role: "shared", Mechanism: "tcx"},
		{InterfaceIndex: 5, Role: "local", Mechanism: "clsact"},
		{InterfaceIndex: 6, Role: "local+shared", Mechanism: "tcx"},
		{InterfaceIndex: 7, Role: "shared"},
	}
	for _, test := range []struct {
		index        uint32
		shared, want bool
	}{
		{4, true, true}, {4, false, false}, {5, true, false}, {5, false, true},
		{6, true, true}, {6, false, true}, {7, true, false}, {0, true, false}, {8, true, false},
	} {
		if got := dnsInterfaceAttached(attachments, test.shared, test.index); got != test.want {
			t.Errorf("interface=%d shared=%t: got %t want %t", test.index, test.shared, got, test.want)
		}
	}
	modes := map[string]string{"sb_ebpf_conn6": "link", "sb_ebpf_udp6": "link"}
	if !cgroupDNSIPv6Attached(modes, false) || cgroupDNSIPv6Attached(modes, true) {
		t.Fatal("TCP hook is sufficient for TCP-only, but missing UDP reply hook must fail closed")
	}
	modes["sb_ebpf_urcv6"] = "link"
	if !cgroupDNSIPv6Attached(modes, true) {
		t.Fatal("all required IPv6 cgroup hooks are attached")
	}
}

func TestDNSIPv6ProbeRejectsUnusableSource(t *testing.T) {
	for _, source := range []string{"::", "::1", "::ffff:192.0.2.1", "fe80::1%lan", "fd53:696e:672d:626f::1"} {
		if dnsIPv6SourceUsable(netip.MustParseAddr(source)) {
			t.Errorf("unexpectedly accepted %s", source)
		}
	}
	if !dnsIPv6SourceUsable(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("expected a global unicast IPv6 source to be accepted")
	}
}

func TestSocketAssignDNSUsesTheInterceptingScope(t *testing.T) {
	i := Inbound{localEnabled: true, localDataPlane: localDataPlaneTC,
		sharedEnabled: true, sharedDataPlane: sharedDataPlaneSocketAssign,
		localDNSMode: dnsModeOff, sharedDNSMode: dnsModeHijack}
	destination := netip.MustParseAddrPort("192.0.2.53:53")
	if mode, valid := i.tcDNSMode(ECommon.TCPathShared); !valid || !hijackDNS(mode, destination) {
		t.Fatal("shared DNS cannot inherit local DNS mode off")
	}
	if mode, valid := i.tcDNSMode(ECommon.TCPathDelivery); !valid || hijackDNS(mode, destination) {
		t.Fatal("shared DNS mode must not hijack local DNS")
	}
}
