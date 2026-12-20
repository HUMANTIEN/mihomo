package features

func Tags() (tags []string) {
	tags = append(tags, "platform_direct")
	if CMFA {
		tags = append(tags, "cmfa")
	}
	if WithLowMemory {
		tags = append(tags, "with_low_memory")
	}
	if NoFakeTCP {
		tags = append(tags, "no_fake_tcp")
	}
	if NoTailscale {
		tags = append(tags, "no_tailscale")
	}
	if NoZeroTier {
		tags = append(tags, "no_zerotier")
	}
	if NoEasyTier {
		tags = append(tags, "no_easytier")
	}
	if WithGVisor {
		tags = append(tags, "with_gvisor")
	}
	if ebpfDNSPolicy {
		tags = append(tags, "with_ebpf", "ebpf_dns_policy", "ebpf_strict_source")
	}
	return
}
