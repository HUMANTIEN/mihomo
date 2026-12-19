//go:build with_ebpf && (linux || android)

package listener

import (
	"strings"
	"testing"

	IN "github.com/metacubex/mihomo/listener/inbound"
	"go.yaml.in/yaml/v3"
)

func TestEBPFDNSAnswerPolicyYAML(t *testing.T) {
	const yamlConfig = `
name: router
port: 0
type: ebpf
local:
  enable: true
  dns-ipv6: off
shared:
  enable: true
  interface: [br-lan]
  dns-ipv6: fake-ip
  dns-source-policy:
    - source-cidr: [192.0.2.7/24, '2001:db8::/64']
      mode: real-ip
      ipv6: off
`
	var mapping map[string]any
	if err := yaml.Unmarshal([]byte(yamlConfig), &mapping); err != nil {
		t.Fatal(err)
	}
	listener, err := ParseListener(mapping)
	if err != nil {
		t.Fatal(err)
	}
	config := listener.Config().(*IN.EBPFOption)
	if config.Local.DNSIPv6 != "off" || config.Shared.DNSIPv6 != "fake-ip" || len(config.Shared.DNSSourcePolicy) != 1 {
		t.Fatalf("DNS opt-in policy was not decoded: %+v", config)
	}
	rule := config.Shared.DNSSourcePolicy[0]
	if len(rule.SourceCIDR) != 2 || rule.SourceCIDR[0] != "192.0.2.7/24" || rule.SourceCIDR[1] != "2001:db8::/64" || rule.Mode != "real-ip" || rule.IPv6 != "off" {
		t.Fatalf("unexpected DNS source policy: %+v", rule)
	}

	conflicting := yamlConfig + `    - source-cidr: [192.0.2.0/24]
      mode: fake-ip
      ipv6: off
`
	if err = yaml.Unmarshal([]byte(conflicting), &mapping); err != nil {
		t.Fatal(err)
	}
	if _, err = ParseListener(mapping); err == nil || !strings.Contains(err.Error(), "conflicting shared.dns-source-policy") {
		t.Fatalf("config parsing must reject a conflicting exact prefix: %v", err)
	}
}
