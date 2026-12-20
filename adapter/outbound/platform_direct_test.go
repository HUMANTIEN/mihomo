package outbound

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/miekg/dns"
)

func newTestPlatformDirect(t *testing.T) *PlatformDirect {
	t.Helper()
	d, err := NewPlatformDirect(PlatformDirectOption{DirectOption: DirectOption{Name: "test", BasicOption: BasicOption{IPVersion: C.IPv4Only}}})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestPlatformDirectVerifiedSelection(t *testing.T) {
	d := newTestPlatformDirect(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	defer server.Close()

	host := server.Certificate().DNSNames[0]
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	serverAddr := server.Listener.Addr().String()
	bad := netip.MustParseAddr("192.0.2.1")
	good := netip.MustParseAddr("192.0.2.2")
	var lookups, probes, connections atomic.Int32
	wrongNameChecked := make(chan struct{})
	d.lookup = func(context.Context, string) ([]netip.Addr, error) {
		lookups.Add(1)
		return []netip.Addr{bad, good}, nil
	}
	d.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		connections.Add(1)
		return (&net.Dialer{}).DialContext(ctx, network, serverAddr)
	}
	d.probe = func(ctx context.Context, name string, ip netip.Addr) error {
		probes.Add(1)
		if ip == bad {
			err := d.probeTLS(ctx, ip, &tls.Config{ServerName: "other.invalid", RootCAs: roots})
			var mismatch x509.HostnameError
			if !errors.As(err, &mismatch) {
				t.Errorf("probe must reject the unrelated certificate hostname: %v", err)
			}
			close(wrongNameChecked)
			return err
		}
		<-wrongNameChecked
		return d.probeTLS(ctx, ip, &tls.Config{ServerName: name, RootCAs: roots})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	metadata := &C.Metadata{Host: host, DstPort: 443}
	for range 2 {
		c, err := d.DialContext(ctx, metadata)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		// Verify that the returned socket is fresh: negotiate the original
		// client's own TLS connection, then send its own HTTP request.
		client := tls.Client(c, &tls.Config{ServerName: host, RootCAs: roots})
		req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/original", nil)
		if err := req.Write(client); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(client), req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(body) != "/original" {
			t.Fatalf("original request failed: body %q, error %v", body, err)
		}
	}
	if lookups.Load() != 1 || probes.Load() != 2 || connections.Load() != 4 {
		t.Fatalf("cache hit should open only the client socket: lookups=%d probes=%d sockets=%d", lookups.Load(), probes.Load(), connections.Load())
	}
}

type platformFakeMapper struct {
	resolver.Enhancer
	ip netip.Addr
}

func (m platformFakeMapper) IsFakeIP(ip netip.Addr) bool { return ip == m.ip }

func TestPlatformDirectNoUsableCandidates(t *testing.T) {
	d := newTestPlatformDirect(t)
	fake := netip.MustParseAddr("198.18.0.1")
	previous := resolver.DefaultHostMapper
	resolver.DefaultHostMapper = platformFakeMapper{ip: fake}
	t.Cleanup(func() { resolver.DefaultHostMapper = previous })
	var lookups atomic.Int32
	d.lookup = func(context.Context, string) ([]netip.Addr, error) {
		lookups.Add(1)
		return []netip.Addr{fake, netip.MustParseAddr("192.168.0.2"), netip.MustParseAddr("100.64.0.2"), netip.MustParseAddr("2001:db8::1"), {}}, nil
	}
	d.probe = func(context.Context, string, netip.Addr) error {
		t.Error("unusable DNS answer was probed")
		return nil
	}
	d.dial = func(context.Context, string, string) (net.Conn, error) {
		t.Error("unusable DNS answer was dialed")
		return nil, errors.New("unexpected dial")
	}
	for range 2 {
		if _, err := d.DialContext(context.Background(), &C.Metadata{Host: "example.test", DstPort: 443}); err == nil {
			t.Fatal("expected no usable DNS addresses")
		}
	}
	if lookups.Load() != 1 {
		t.Fatalf("negative cache missed: %d lookups", lookups.Load())
	}
	if _, err := d.DialContext(context.Background(), &C.Metadata{DstIP: fake, DstPort: 443}); err == nil {
		t.Fatal("fake IP without a hostname was allowed")
	}
}

func TestPlatformDirectCanceledValidation(t *testing.T) {
	d := newTestPlatformDirect(t)
	ip := netip.MustParseAddr("192.0.2.2")
	started, stopped := make(chan struct{}), make(chan struct{})
	var probes atomic.Int32
	d.lookup = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{ip}, nil }
	d.probe = func(ctx context.Context, _ string, _ netip.Addr) error {
		if probes.Add(1) != 1 {
			return nil
		}
		close(started)
		<-ctx.Done()
		close(stopped)
		return ctx.Err()
	}
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	leader, cancel := context.WithCancel(ctx)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := d.candidate(leader, "example.test")
		result <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("validation did not start")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("want cancellation, got %v", err)
		}
	case <-ctx.Done():
		t.Fatal("canceled caller remained blocked")
	}
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("canceled validation remained active")
	}
	if got, err := d.candidate(ctx, "example.test"); err != nil || got != ip {
		t.Fatalf("cancellation poisoned another caller: got %v, %v", got, err)
	}
}

func TestPlatformDirectDoHAnswerOwner(t *testing.T) {
	host, alias := "service.example.", "cdn.example."
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			t.Error("not a DoH wire request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var query dns.Msg
		if err := query.Unpack(body); err != nil || len(query.Question) != 1 || query.Question[0].Name != host {
			t.Errorf("unexpected query: %v, %v", query.Question, err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply := new(dns.Msg).SetReply(&query)
		reply.Answer = []dns.RR{
			&dns.A{Hdr: dns.RR_Header{Name: "other.example.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 1)},
			&dns.CNAME{Hdr: dns.RR_Header{Name: host, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: alias},
			&dns.A{Hdr: dns.RR_Header{Name: alias, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 2)},
		}
		wire, err := reply.Pack()
		if err != nil {
			t.Errorf("pack reply: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got := queryPlatformDoH(ctx, server.Client(), server.URL, host, dns.TypeA)
	if want := []netip.Addr{netip.MustParseAddr("192.0.2.2")}; !slices.Equal(got, want) {
		t.Fatalf("got %v; want only the address of the queried host's alias: %v", got, want)
	}
}
