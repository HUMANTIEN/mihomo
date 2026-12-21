//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net"
	"net/netip"
	"sync"
	"time"

	ECommon "github.com/CHIZI-0618/sing-ebpf"
)

const (
	sharedUDPClientShardCount = 16
	sharedUDPReplyAliasLimit  = 64
)

type sharedUDPClientTable struct {
	clientShards [sharedUDPClientShardCount]sharedUDPClientShard
}

type sharedUDPClientShard struct {
	access  sync.RWMutex
	clients map[netip.AddrPort]*sharedUDPClientState
}

type sharedUDPClientState struct {
	access          sync.Mutex
	bindings        map[netip.AddrPort]*sharedUDPRedirectBinding
	tokens          map[netip.Addr]netip.AddrPort
	replyAliasCount int
}

type sharedUDPRedirectBinding struct {
	original   ECommon.OriginalDestination
	address    netip.Addr
	packetInfo []byte
	flow       *ECommon.SharedPacketRewriteFlowHandle
	replyAlias bool
	lastActive time.Time
}

func (t *sharedUDPClientTable) clientShard(client netip.AddrPort) *sharedUDPClientShard {
	port := client.Port()
	return &t.clientShards[(port^port>>8)&(sharedUDPClientShardCount-1)]
}

func (t *sharedUDPClientTable) cachedPacketState(client netip.AddrPort, token netip.Addr) (*sharedUDPClientState, *sharedUDPRedirectBinding) {
	shard := t.clientShard(client)
	shard.access.RLock()
	defer shard.access.RUnlock()
	state := shard.clients[client]
	if state == nil {
		return nil, nil
	}
	state.access.Lock()
	defer state.access.Unlock()
	binding := state.bindings[state.tokens[token]]
	if binding == nil {
		return nil, nil
	}
	binding.lastActive = time.Now()
	return state, binding
}

// bind transfers ownership of one backend reference per installed binding.
// A duplicate/rejected input or a displaced binding is returned for release.
// An expected state is used for replies, which must not revive an expired client.
func (t *sharedUDPClientTable) bind(client netip.AddrPort, expected *sharedUDPClientState, original ECommon.OriginalDestination, token netip.Addr, flow *ECommon.SharedPacketRewriteFlowHandle, now time.Time) (*sharedUDPClientState, *sharedUDPRedirectBinding, *ECommon.SharedPacketRewriteFlowHandle) {
	shard := t.clientShard(client)
	shard.access.RLock()
	state := shard.clients[client]
	if state != nil || expected != nil {
		defer shard.access.RUnlock()
		if expected != nil && state != expected {
			return nil, nil, flow
		}
	} else {
		shard.access.RUnlock()
		shard.access.Lock()
		defer shard.access.Unlock()
		state = shard.clients[client]
		if state == nil {
			state = &sharedUDPClientState{
				bindings: make(map[netip.AddrPort]*sharedUDPRedirectBinding),
				tokens:   make(map[netip.Addr]netip.AddrPort),
			}
			if shard.clients == nil {
				shard.clients = make(map[netip.AddrPort]*sharedUDPClientState)
			}
			shard.clients[client] = state
		}
	}

	state.access.Lock()
	defer state.access.Unlock()
	destination := original.Destination
	previous := state.bindings[destination]
	replyAlias := expected != nil
	if previous != nil && (replyAlias || (previous.address == token && *previous.flow == *flow)) {
		previous.lastActive = now
		return state, previous, flow
	}
	if replyAlias && state.replyAliasCount >= sharedUDPReplyAliasLimit {
		return state, nil, flow
	}
	binding := &sharedUDPRedirectBinding{
		original: original, address: token, packetInfo: sourcePacketInfo(token),
		flow: flow, replyAlias: replyAlias, lastActive: now,
	}
	var release *ECommon.SharedPacketRewriteFlowHandle
	if previous != nil {
		state.removeBinding(destination, previous)
		release = previous.flow
	}
	state.bindings[destination] = binding
	state.tokens[token] = destination
	if replyAlias {
		state.replyAliasCount++
	}
	return state, binding, release
}

// The caller holds access. A backend token identifies one original destination for this client.
func (s *sharedUDPClientState) removeBinding(destination netip.AddrPort, binding *sharedUDPRedirectBinding) {
	delete(s.bindings, destination)
	delete(s.tokens, binding.address)
	if binding.replyAlias {
		s.replyAliasCount--
	}
}

// An active source socket can talk to many peers. Retire idle destinations
// independently; keeping one peer active must not pin the others' kernel flows.
func (t *sharedUDPClientTable) sweepIdleAt(now time.Time, idleTimeout time.Duration) (released []*ECommon.SharedPacketRewriteFlowHandle) {
	deadline := now.Add(-idleTimeout)
	for i := range t.clientShards {
		shard := &t.clientShards[i]
		shard.access.Lock()
		for client, state := range shard.clients {
			state.access.Lock()
			for dest, binding := range state.bindings {
				if !binding.lastActive.After(deadline) {
					state.removeBinding(dest, binding)
					released = append(released, binding.flow)
				}
			}
			if len(state.bindings) == 0 {
				delete(shard.clients, client)
			}
			state.access.Unlock()
		}
		shard.access.Unlock()
	}
	return released
}

func (s *sharedUDPClientState) redirectBinding(destination netip.AddrPort) *sharedUDPRedirectBinding {
	s.access.Lock()
	defer s.access.Unlock()
	binding := s.bindings[destination]
	if binding != nil {
		binding.lastActive = time.Now()
	}
	return binding
}

func (s *sharedUDPClientState) replyTemplate(destination netip.AddrPort) (*ECommon.SharedPacketRewriteFlowHandle, net.HardwareAddr) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.replyAliasCount < sharedUDPReplyAliasLimit {
		for _, binding := range s.bindings {
			if binding.address.Is4() == destination.Addr().Is4() {
				return binding.flow, binding.original.SourceMAC
			}
		}
	}
	return nil, nil
}
