//go:build with_ebpf && (linux || android)

// SPDX-License-Identifier: GPL-3.0-only
// Admission policy adapted from liuran001/mihomo, Alpha commit
// b2e3578838a0b734b354dacf119f5a1619627dbe, listener/sing_ebpf/dns_relay_limiter.go.
// https://github.com/liuran001/mihomo

package sing_ebpf

import (
	"context"
	"net"
	"net/netip"
	"sync"
)

type dnsRelayProtocol uint8

const (
	dnsRelayUDP dnsRelayProtocol = iota
	dnsRelayTCP
)

type dnsRelayBudget struct {
	limit    int
	share    int
	active   int
	byClient map[netip.Addr]int
}

// One UDP slot covers a query and its reply. One TCP slot covers the whole
// connection, including idle reads, so each transport has its own budget.
type dnsRelayLimiter struct {
	mutex   sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	stopped bool
	workers sync.WaitGroup
	budgets [2]dnsRelayBudget
}

// A ticket also tracks synchronous overload replies, which must finish before
// shutdown tears down their reply sockets and flow bindings.
type dnsRelayTicket struct {
	owner  *dnsRelayLimiter
	budget *dnsRelayBudget
	client netip.Addr
}

func newDNSRelayLimiter(parent context.Context) *dnsRelayLimiter {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	return &dnsRelayLimiter{
		ctx: ctx, cancel: cancel,
		budgets: [2]dnsRelayBudget{
			{limit: 256, share: 16},
			{limit: 128, share: 8},
		},
	}
}

func (l *dnsRelayLimiter) acquire(protocol dnsRelayProtocol, client netip.Addr) dnsRelayTicket {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	if l.stopped || l.ctx.Err() != nil {
		return dnsRelayTicket{}
	}
	l.workers.Add(1)
	client = client.Unmap()
	ticket := dnsRelayTicket{owner: l, client: client}
	budget := &l.budgets[protocol]
	// Local processes share a source IP. Let that identity use spare capacity,
	// then reserve headroom for other clients once half the slots are occupied.
	if budget.active >= budget.limit || budget.active >= budget.limit/2 && budget.byClient[client] >= budget.share {
		return ticket
	}
	if budget.byClient == nil {
		budget.byClient = make(map[netip.Addr]int)
	}
	budget.active++
	budget.byClient[client]++
	ticket.budget = budget
	return ticket
}

func (t dnsRelayTicket) release() {
	l := t.owner
	l.mutex.Lock()
	if budget := t.budget; budget != nil {
		budget.active--
		if budget.byClient[t.client] == 1 {
			delete(budget.byClient, t.client)
		} else {
			budget.byClient[t.client]--
		}
	}
	l.mutex.Unlock()
	l.workers.Done()
}

func (l *dnsRelayLimiter) close() {
	l.mutex.Lock()
	l.stopped = true
	l.cancel()
	l.mutex.Unlock()
	l.workers.Wait()
}

func (i *Inbound) dnsLimiter() *dnsRelayLimiter {
	i.dnsRelayOnce.Do(func() {
		i.dnsRelays = newDNSRelayLimiter(i.ctx)
	})
	return i.dnsRelays
}

// Retain the exact reply binding before starting asynchronous work. Overload
// replies stay on the reader goroutine and create no additional DNS worker.
func (l *dnsRelayLimiter) startUDP(client netip.Addr, retain func() bool, release, work, refuse func()) bool {
	ticket := l.acquire(dnsRelayUDP, client)
	if ticket.owner == nil {
		return false
	}
	if !retain() {
		ticket.release()
		return false
	}
	finish := func() {
		release()
		ticket.release()
	}
	if ticket.budget == nil {
		defer finish()
		refuse()
		return false
	}
	go func() {
		defer finish()
		work()
	}()
	return true
}

func (i *Inbound) startUDPDNSRelay(ctx context.Context, data []byte, client netip.AddrPort, state *udpClientState, destination netip.AddrPort) {
	i.dnsLimiter().startUDP(client.Addr(), func() bool {
		return i.udpClientTable.retainDNS(client, state)
	}, func() {
		i.udpClientTable.releaseDNS(state)
	}, func() {
		i.relayUDPDNS(ctx, data, client, state, destination)
	}, func() {
		if reply, ok := refusedDNSReply(data); ok {
			if err := i.writeUDPReply(client, state, destination, reply); err != nil {
				i.udpWarnings.cleanup.warn(i.logWarn, "write refused UDP DNS reply: ", err)
			}
		}
	})
}

func (s *sharedRewrite) startUDPDNSRelay(ctx context.Context, data []byte, client netip.AddrPort, state *sharedUDPClientState, binding *sharedUDPRedirectBinding) {
	s.inbound.dnsLimiter().startUDP(client.Addr(), func() bool {
		return s.sharedUDPClientTable.retainDNS(client, state, binding)
	}, func() {
		s.releaseFlow(state.releaseDNS(binding))
	}, func() {
		s.relaySharedUDPDNS(ctx, data, client, binding)
	}, func() {
		if reply, ok := refusedDNSReply(data); ok {
			if err := s.listeners.writeUDP(reply, binding.packetInfo, client, binding.address); err != nil {
				s.udpWarnings.cleanup.warn(s.inbound.logWarn, "write refused shared UDP DNS reply: ", err)
			}
		}
	})
}

func (i *Inbound) startTCPDNSRelay(ctx context.Context, conn net.Conn, client netip.Addr) {
	ticket := i.dnsLimiter().acquire(dnsRelayTCP, client)
	if ticket.owner == nil {
		_ = conn.Close()
		return
	}
	if ticket.budget == nil {
		defer ticket.release()
		_ = conn.Close()
		return
	}
	go func() {
		defer ticket.release()
		i.relayTCPDNS(ctx, conn)
	}()
}
