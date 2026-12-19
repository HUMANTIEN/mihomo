//go:build with_ebpf && (linux || android)

package sing_ebpf

import kernelRuntime "github.com/CHIZI-0618/sing-ebpf/runtime"

type sharedKernelRuntime = kernelRuntime.SharedPacketRewriteRuntime

func newSharedKernelRuntime(hooks sharedKernelRuntimeHooks, priority uint16) sharedKernelRuntime {
	return &sharedARPRuntime{
		sharedKernelRuntime: kernelRuntime.NewSharedPacketRewriteRuntime(kernelRuntime.SharedPacketRewriteRuntimeConfig{
			Hooks:    hooks,
			Priority: priority,
		}),
	}
}

// sharedKernelRuntimeHooks are the adapter-side callbacks sing-ebpf's shared
// packet-rewrite runtime requests.
type sharedKernelRuntimeHooks = kernelRuntime.SharedPacketRewriteHooks