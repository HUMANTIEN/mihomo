//go:build !with_ebpf || (!linux && !android)

package features

const ebpfDNSPolicy = false
