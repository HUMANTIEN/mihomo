package outbound

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/lru"
	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/miekg/dns"
)

const (
	platformCacheTTL         = 30 * time.Second
	platformNegativeTTL      = 15 * time.Second
	platformCacheSize        = 256
	platformMaxCandidates    = 8
	platformDiscoveryTimeout = 1500 * time.Millisecond
	platformProbeTimeout     = 2 * time.Second
)

var platformSharedIPv4 = netip.MustParsePrefix("100.64.0.0/10")

// PlatformDirectOption configures a direct-only outbound. DoH endpoints are optional
// additional candidate sources, never proxy servers or replacements for the DNS service.
type PlatformDirectOption struct {
	DirectOption
	DoH []string `proxy:"doh,omitempty"`
}

type platformCandidate struct {
	ip  netip.Addr
	err error
}

type platformLookup struct {
	done chan struct{}
	ip   netip.Addr
	err  error
}

type PlatformDirect struct {
	*Direct
	doh     []*url.URL
	mu      sync.Mutex
	cache   *lru.LruCache[string, platformCandidate]
	pending map[string]*platformLookup
	// Limit simultaneous discovery across destinations as well as per destination.
	workers chan struct{}
	lookup  func(context.Context, string) ([]netip.Addr, error)
	dial    func(context.Context, string, string) (net.Conn, error)
	probe   func(context.Context, string, netip.Addr) error
}

func NewPlatformDirect(option PlatformDirectOption) (*PlatformDirect, error) {
	if option.DialerProxy != "" || option.DialerForAPI != nil {
		return nil, errors.New("platform-direct requires a direct dialer")
	}
	if len(option.DoH) > 2 {
		return nil, errors.New("platform-direct supports at most two DoH endpoints")
	}
	d := &PlatformDirect{
		Direct: NewDirectWithOption(option.DirectOption),
		cache: lru.New(
			lru.WithSize[string, platformCandidate](platformCacheSize),
			lru.WithAge[string, platformCandidate](int64(platformCacheTTL/time.Second)),
		),
		pending: make(map[string]*platformLookup),
		workers: make(chan struct{}, 16),
	}
	d.tp = C.PlatformDirect
	for _, endpoint := range option.DoH {
		u, err := url.Parse(endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
			return nil, errors.New("platform-direct DoH requires an HTTPS URL without credentials, query or fragment")
		}
		d.doh = append(d.doh, u)
	}
	d.lookup = d.lookupDirect
	d.dial = d.dialDirect
	d.probe = func(ctx context.Context, host string, ip netip.Addr) error {
		return d.probeTLS(ctx, ip, &tls.Config{ServerName: host})
	}
	return d, nil
}

func (d *PlatformDirect) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	host := strings.ToLower(strings.TrimSuffix(metadata.Host, "."))
	literal, _ := netip.ParseAddr(host)
	if resolver.IsFakeIP(literal.Unmap()) || host == "" && resolver.IsFakeIP(metadata.DstIP.Unmap()) {
		return nil, errors.New("platform-direct: cannot dial a fake IP without its hostname")
	}
	if metadata.DstPort != 443 || host == "" || literal.IsValid() {
		return d.Direct.DialContext(ctx, metadata)
	}
	if err := d.loopBack.CheckConn(metadata); err != nil {
		return nil, err
	}
	ip, err := d.candidate(ctx, host)
	if err != nil {
		return nil, err
	}
	// The TLS validation connection was closed. This connection carries the
	// original client's bytes untouched (including its own TLS handshake).
	conn, err := d.dialIP(ctx, ip, "443")
	if err != nil {
		if ctx.Err() == nil {
			d.mu.Lock()
			if c, ok := d.cache.Get(host); ok && c.ip == ip {
				d.cache.Delete(host)
			}
			d.mu.Unlock()
		}
		return nil, err
	}
	return d.loopBack.NewConn(NewConn(conn, d)), nil
}

func (d *PlatformDirect) dialDirect(ctx context.Context, network, address string) (net.Conn, error) {
	return dialer.DialContext(ctx, network, address, append(d.DialOptions(), dialer.WithResolver(resolver.DirectHostResolver))...)
}

func (d *PlatformDirect) dialIP(ctx context.Context, ip netip.Addr, port string) (net.Conn, error) {
	network := "tcp6"
	if ip.Is4() {
		network = "tcp4"
	}
	return d.dial(ctx, network, net.JoinHostPort(ip.String(), port))
}

func (d *PlatformDirect) lookupDirect(ctx context.Context, host string) ([]netip.Addr, error) {
	switch d.prefer {
	case C.IPv4Only:
		return resolver.LookupIPv4WithResolver(ctx, host, resolver.DirectHostResolver)
	case C.IPv6Only:
		return resolver.LookupIPv6WithResolver(ctx, host, resolver.DirectHostResolver)
	default:
		return resolver.LookupIPWithResolver(ctx, host, resolver.DirectHostResolver)
	}
}

func (d *PlatformDirect) usableIP(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !platformSharedIPv4.Contains(ip) && !resolver.IsFakeIP(ip) &&
		(ip.Is4() && d.prefer != C.IPv6Only || ip.Is6() && d.prefer != C.IPv4Only && !resolver.DisableIPv6)
}

func (d *PlatformDirect) candidate(ctx context.Context, host string) (netip.Addr, error) {
	for {
		if err := ctx.Err(); err != nil {
			return netip.Addr{}, err
		}
		d.mu.Lock()
		if c, ok := d.cache.Get(host); ok && (c.err != nil || d.usableIP(c.ip)) {
			d.mu.Unlock()
			return c.ip, c.err
		}
		if p, ok := d.pending[host]; ok {
			d.mu.Unlock()
			select {
			case <-ctx.Done():
				return netip.Addr{}, ctx.Err()
			case <-p.done:
				// Another caller's cancellation must not cancel this caller.
				if errors.Is(p.err, context.Canceled) || errors.Is(p.err, context.DeadlineExceeded) {
					continue
				}
				return p.ip, p.err
			}
		}
		d.mu.Unlock()
		select {
		case d.workers <- struct{}{}:
		case <-ctx.Done():
			return netip.Addr{}, ctx.Err()
		}
		d.mu.Lock()
		// A caller may have filled the cache or started the lookup while we
		// waited for capacity.
		if c, ok := d.cache.Get(host); ok && (c.err != nil || d.usableIP(c.ip)) {
			d.mu.Unlock()
			<-d.workers
			return c.ip, c.err
		}
		if _, exists := d.pending[host]; exists {
			d.mu.Unlock()
			<-d.workers
			continue
		}
		p := &platformLookup{done: make(chan struct{})}
		d.pending[host] = p
		d.mu.Unlock()

		p.ip, p.err = d.discover(ctx, host)
		d.mu.Lock()
		if p.err == nil {
			d.cache.Set(host, platformCandidate{ip: p.ip})
		} else if ctx.Err() == nil {
			d.cache.SetWithExpire(host, platformCandidate{err: p.err}, time.Now().Add(platformNegativeTTL))
		}
		delete(d.pending, host)
		close(p.done)
		d.mu.Unlock()
		<-d.workers
		return p.ip, p.err
	}
}

func (d *PlatformDirect) discover(ctx context.Context, host string) (netip.Addr, error) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	lookupCtx, cancelLookups := context.WithTimeout(ctx, platformDiscoveryTimeout)
	defer cancelLookups()
	// Reserve candidate slots per resolver so a long answer cannot crowd out
	// other sources. Probe answers as they arrive rather than waiting for DoH.
	sources := 1 + len(d.doh)
	answers := make(chan []netip.Addr, sources)
	go func() {
		ips, _ := d.lookup(lookupCtx, host)
		answers <- ips
	}()
	for _, endpoint := range d.doh {
		go func() { answers <- d.lookupDoH(lookupCtx, endpoint, host) }()
	}
	var candidates [platformMaxCandidates]netip.Addr
	seen, probing := 0, 0
	results := make(chan netip.Addr, platformMaxCandidates)
	lookupDone := lookupCtx.Done()
	ready := answers
	for sources > 0 || probing > 0 {
		select {
		case <-ctx.Done():
			return netip.Addr{}, ctx.Err()
		case <-lookupDone:
			lookupDone = nil
			ready = nil
			sources = 0
		case ips := <-ready:
			sources--
			left := platformMaxCandidates / (1 + len(d.doh))
			for _, ip := range ips {
				ip = ip.Unmap()
				if !d.usableIP(ip) || slices.Contains(candidates[:seen], ip) {
					continue
				}
				candidates[seen] = ip
				seen++
				probing++
				left--
				go func() { results <- d.validateCandidate(ctx, host, ip) }()
				if left == 0 {
					break
				}
			}
		case ip := <-results:
			probing--
			if ip.IsValid() && ctx.Err() == nil {
				return ip, nil
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return netip.Addr{}, err
	}
	if seen == 0 {
		return netip.Addr{}, fmt.Errorf("platform-direct: no usable DNS addresses for %s", host)
	}
	return netip.Addr{}, fmt.Errorf("platform-direct: no TLS-verified address for %s", host)
}

func (d *PlatformDirect) validateCandidate(ctx context.Context, host string, ip netip.Addr) netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, platformProbeTimeout)
	defer cancel()
	if d.prefer == C.IPv4Prefer && ip.Is6() || d.prefer == C.IPv6Prefer && ip.Is4() {
		timer := time.NewTimer(250 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return netip.Addr{}
		}
	}
	if d.probe(ctx, host, ip) != nil {
		return netip.Addr{}
	}
	return ip
}

func (d *PlatformDirect) probeTLS(ctx context.Context, ip netip.Addr, config *tls.Config) error {
	c, err := d.dialIP(ctx, ip, "443")
	if err != nil {
		return err
	}
	// Register probe sockets as well as client sockets for loopback detection.
	conn := d.loopBack.NewConn(NewConn(c, d))
	defer conn.Close()
	return tls.Client(conn, config).HandshakeContext(ctx)
}

func (d *PlatformDirect) lookupDoH(ctx context.Context, endpoint *url.URL, host string) []netip.Addr {
	transport := &http.Transport{
		DialContext:       d.dialDoH,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var types []uint16
	if d.prefer != C.IPv6Only {
		types = append(types, dns.TypeA)
	}
	if !resolver.DisableIPv6 && d.prefer != C.IPv4Only {
		types = append(types, dns.TypeAAAA)
	}
	answers := make(chan []netip.Addr, len(types))
	for _, qtype := range types {
		go func() { answers <- queryPlatformDoH(ctx, client, endpoint.String(), host, qtype) }()
	}
	var ips []netip.Addr
	for range types {
		ips = append(ips, <-answers...)
	}
	return ips
}

func (d *PlatformDirect) dialDoH(ctx context.Context, _, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	// Bootstrap through the direct resolver, never via alternate DoH or a proxy.
	ips, err := d.lookupDirect(ctx, host)
	if err != nil {
		return nil, err
	}
	attempts := 0
	for _, ip := range ips {
		ip = ip.Unmap()
		if !d.usableIP(ip) {
			continue
		}
		if attempts == platformMaxCandidates {
			break
		}
		attempts++
		attempt, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		conn, err := d.dialIP(attempt, ip, port)
		cancel()
		if err == nil {
			return d.loopBack.NewConn(NewConn(conn, d)), nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("platform-direct: no reachable DoH address for %s", host)
}

func queryPlatformDoH(ctx context.Context, client *http.Client, endpoint, host string, qtype uint16) []netip.Addr {
	query := new(dns.Msg).SetQuestion(dns.Fqdn(host), qtype)
	query.Id = 0 // RFC 8484: the HTTPS request pairs the response with its query.
	wire, err := query.Pack()
	if err != nil {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	var reply dns.Msg
	if err != nil || len(body) > 65535 || reply.Unpack(body) != nil || !reply.Response || reply.Truncated || reply.Id != query.Id || reply.Rcode != dns.RcodeSuccess || len(reply.Question) != 1 || !strings.EqualFold(reply.Question[0].Name, query.Question[0].Name) || reply.Question[0].Qtype != qtype || reply.Question[0].Qclass != dns.ClassINET {
		return nil
	}
	// Ignore unrelated answer records; also handle a bounded CNAME chain.
	name := query.Question[0].Name
	for range 8 {
		var ips []netip.Addr
		var alias string
		for _, rr := range reply.Answer {
			if !strings.EqualFold(rr.Header().Name, name) || rr.Header().Class != dns.ClassINET {
				continue
			}
			switch value := rr.(type) {
			case *dns.A:
				if qtype == dns.TypeA {
					ip, _ := netip.AddrFromSlice(value.A)
					ips = append(ips, ip.Unmap())
				}
			case *dns.AAAA:
				if qtype == dns.TypeAAAA {
					ip, _ := netip.AddrFromSlice(value.AAAA)
					ips = append(ips, ip)
				}
			case *dns.CNAME:
				alias = value.Target
			}
		}
		if len(ips) > 0 || alias == "" {
			return ips
		}
		name = alias
	}
	return nil
}
