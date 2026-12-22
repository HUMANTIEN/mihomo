//go:build linux && with_ebpf && ebpf_integration

package sing_ebpf

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/component/nat"
	"github.com/metacubex/mihomo/listener/sing_tun"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/sagernet/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const (
	compareSharedChild = "MIHOMO_TEST_DATAPLANE_SHARED_NETNS"
	compareLocalChild  = "MIHOMO_TEST_DATAPLANE_LOCAL_NETNS"
	compareLocalProbe  = "MIHOMO_TEST_DATAPLANE_LOCAL_PROBE"
	compareCgroupPath  = "MIHOMO_TEST_DATAPLANE_CGROUP"
)

// TestSharedEthernetDataPlaneComparison compares both supported shared planes
// against the same Ethernet veth and echo tunnel in a disposable network namespace.
func TestSharedEthernetDataPlaneComparison(t *testing.T) {
	if os.Getenv(compareSharedChild) != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run", "^TestSharedEthernetDataPlaneComparison$", "-test.v")
		cmd.Env = append(os.Environ(), compareSharedChild+"=1")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated shared Ethernet comparison: %v\n%s", err, out)
		}
		t.Logf("%s", out)
		return
	}

	current, err := os.Stat("/proc/self/ns/net")
	rawSharedMust(t, "stat comparison namespace", err)
	parent, err := os.Stat("/proc/" + strconv.Itoa(os.Getppid()) + "/ns/net")
	rawSharedMust(t, "stat parent namespace", err)
	if os.SameFile(current, parent) {
		t.Fatal("refusing to attach shared comparison outside its disposable network namespace")
	}
	loopback, err := netlink.LinkByName("lo")
	rawSharedMust(t, "find shared comparison loopback", err)
	rawSharedMust(t, "bring shared comparison loopback up", netlink.LinkSetUp(loopback))

	const iface, peerName = "lan0", "client0"
	clientIP := netip.MustParseAddr("192.0.2.2")
	gatewayIP := netip.MustParseAddr("192.0.2.1")
	dest := netip.MustParseAddrPort("203.0.113.20:18765")
	client, err := newTCNamespace()
	rawSharedMust(t, "create shared comparison client namespace", err)
	t.Cleanup(func() { rawSharedMust(t, "close shared comparison client namespace", client.Close()) })
	clientNS, err := netns.GetFromPath(client.Path())
	rawSharedMust(t, "open shared comparison client namespace", err)
	t.Cleanup(func() { rawSharedMust(t, "close shared comparison client namespace fd", clientNS.Close()) })
	rawSharedMust(t, "create shared comparison Ethernet pair", netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: iface}, PeerName: peerName, PeerNamespace: netlink.NsFd(clientNS),
	}))
	gatewayLink, err := netlink.LinkByName(iface)
	rawSharedMust(t, "find shared comparison gateway link", err)
	rawSharedMust(t, "address shared comparison gateway link", addressRawSharedLink(gatewayLink, netip.PrefixFrom(gatewayIP, 24)))
	rawSharedMust(t, "configure shared comparison client", bindInNamespace(client.Path(), func() error {
		link, err := netlink.LinkByName(peerName)
		if err != nil {
			return err
		}
		if err := addressRawSharedLink(link, netip.PrefixFrom(clientIP, 24)); err != nil {
			return err
		}
		return netlink.RouteAdd(&netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       rawSharedIPNet(netip.PrefixFrom(dest.Addr(), dest.Addr().BitLen())),
			Gw:        gatewayIP.AsSlice(),
		})
	}))

	for _, plane := range []string{"packet_rewrite", "socket_assign"} {
		t.Run(plane, func(t *testing.T) {
			echo := comparisonEcho(t, "shared-"+plane, clientIP, dest)
			inbound, err := New(t.Context(), LC.EBPF{
				Network: []string{"tcp", "udp"},
				Local:   LC.EBPFLocal{Enable: new(false)},
				Shared: LC.EBPFShared{
					Enable: new(true), DataPlane: plane, Interface: []string{iface},
					IPv6: new(false), DNSMode: "respect_policy", IncludeSourceCIDR: []netip.Prefix{netip.PrefixFrom(clientIP, 32)},
					BypassPrivateAddress: new(true),
				},
			}, echo, inbound.WithInName("shared-"+plane))
			if err != nil {
				if plane == "socket_assign" && socketAssignUnavailable(err) {
					t.Skipf("SKIP shared socket_assign unsupported by this kernel: %v", err)
				}
				t.Fatalf("start shared %s dataplane: %v", plane, err)
			}
			listener := inbound.(*Inbound)
			t.Cleanup(func() { rawSharedMust(t, "close shared comparison inbound", listener.Close()) })
			checkRawSharedEcho(t, client, rawSharedFlow{clientIP, dest}, "shared-"+plane)
			measureComparisonEcho(t, func() { checkSharedComparisonEcho(t, client, clientIP, dest, "shared-"+plane) })
		})
	}
}

// TestLocalDataPlaneComparison compares local cgroup and TC interception from
// separate test processes in disposable network namespaces.
func TestLocalDataPlaneComparison(t *testing.T) {
	if os.Getenv(compareLocalProbe) == "1" {
		if err := joinComparisonCgroup(os.Getenv(compareCgroupPath)); err != nil {
			t.Skipf("SKIP local probe cgroup isolation unavailable: %v", err)
		}
		source := netip.MustParseAddr("192.0.2.1")
		dest := netip.MustParseAddrPort("203.0.113.20:18765")
		name := os.Getenv("MIHOMO_TEST_DATAPLANE_NAME")
		if os.Getenv("MIHOMO_TEST_DATAPLANE_BENCH") == "1" {
			measureComparisonEcho(t, func() { checkLocalComparisonEcho(t, source, dest, name) })
		} else {
			checkLocalComparisonEcho(t, source, dest, name)
		}
		return
	}
	if os.Getenv(compareLocalChild) == "1" {
		runLocalDataPlaneChild(t, os.Getenv("MIHOMO_TEST_DATAPLANE_PLANE"))
		return
	}

	cgroupPath, createErr := createComparisonCgroup()
	if createErr == nil {
		defer func() {
			if err := os.Remove(cgroupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Errorf("remove dedicated comparison cgroup: %v", err)
			}
		}()
	}
	for _, plane := range []string{"cgroup", "tc"} {
		t.Run(plane, func(t *testing.T) {
			if plane == "cgroup" && createErr != nil {
				t.Skipf("local cgroup unavailable: %v", createErr)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run", "^TestLocalDataPlaneComparison$", "-test.v")
			cmd.Env = append(os.Environ(), compareLocalChild+"=1", compareCgroupPath+"="+cgroupPath, "MIHOMO_TEST_DATAPLANE_PLANE="+plane)
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWNET}
			out, err := cmd.CombinedOutput()
			if strings.Contains(string(out), "SKIP local cgroup") || strings.Contains(string(out), "SKIP local probe cgroup") {
				t.Skipf("%s", out)
			}
			if err != nil {
				t.Fatalf("isolated local %s comparison: %v\n%s", plane, err, out)
			}
			t.Logf("%s", out)
		})
	}
}

func runLocalDataPlaneChild(t *testing.T, plane string) {
	if plane != "cgroup" && plane != "tc" {
		t.Fatalf("unknown local comparison dataplane %q", plane)
	}
	current, err := os.Stat("/proc/self/ns/net")
	rawSharedMust(t, "stat local comparison namespace", err)
	parent, err := os.Stat("/proc/" + strconv.Itoa(os.Getppid()) + "/ns/net")
	rawSharedMust(t, "stat parent namespace", err)
	if os.SameFile(current, parent) {
		t.Fatal("refusing to attach local comparison outside its disposable network namespace")
	}

	loopback, err := netlink.LinkByName("lo")
	rawSharedMust(t, "find local comparison loopback", err)
	rawSharedMust(t, "bring local comparison loopback up", netlink.LinkSetUp(loopback))
	const iface = "uplink0"
	source := netip.MustParseAddr("192.0.2.1")
	gateway := netip.MustParseAddr("192.0.2.2")
	dest := netip.MustParseAddrPort("203.0.113.20:18765")
	if err := setupLocalComparisonUplink(t, iface, source, gateway); err != nil {
		t.Fatalf("configure isolated local comparison uplink: %v", err)
	}
	if err := sing_tun.DefaultInterfaceFinder.Update(); err != nil {
		t.Fatalf("refresh isolated local comparison interface inventory: %v", err)
	}
	cgroupPath := ""
	if plane == "cgroup" {
		cgroupPath = os.Getenv(compareCgroupPath)
	}
	echo := comparisonEcho(t, "local-"+plane, source, dest)
	inbound, err := New(t.Context(), LC.EBPF{
		Network: []string{"tcp", "udp"},
		Local: LC.EBPFLocal{
			Enable: new(true), DataPlane: plane, CgroupPath: cgroupPath,
			IPv6: new(false), DNSMode: "off", BypassPrivateAddress: new(false),
		},
	}, echo, inbound.WithInName("local-"+plane))
	if err != nil {
		if plane == "cgroup" && localCgroupUnavailable(err) {
			t.Skipf("SKIP local cgroup attachment unavailable: %v", err)
		}
		t.Fatalf("start local %s dataplane: %v", plane, err)
	}
	listener := inbound.(*Inbound)
	t.Cleanup(func() { rawSharedMust(t, "close local comparison inbound", listener.Close()) })
	if plane == "tc" {
		waitForLocalTCAttachment(t, listener, iface)
	}
	runLocalComparisonProbe(t, "local-"+plane, false)
	runLocalComparisonProbe(t, "local-"+plane, true)
}

func waitForLocalTCAttachment(t *testing.T, listener *Inbound, interfaceName string) {
	t.Helper()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	var attachments []string
	for {
		attachments = listener.tcAttachmentDescriptions()
		for _, attachment := range attachments {
			if strings.HasPrefix(attachment, interfaceName+"(local,") {
				return
			}
		}
		select {
		case <-ticker.C:
		case <-deadline.C:
			t.Fatalf("local TC did not attach to %s (monitored default=%q, attachments=%+v)",
				interfaceName, listener.monitoredDefaultInterfaceName(), attachments)
		}
	}
}

func runLocalComparisonProbe(t *testing.T, name string, benchmark bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run", "^TestLocalDataPlaneComparison$", "-test.v")
	cmd.Env = append(os.Environ(), compareLocalProbe+"=1", compareCgroupPath+"="+os.Getenv(compareCgroupPath), "MIHOMO_TEST_DATAPLANE_NAME="+name)
	if benchmark {
		cmd.Env = append(cmd.Env, "MIHOMO_TEST_DATAPLANE_BENCH=1")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("local %s echo probe failed: %v\n%s", name, err, out)
	}
	t.Logf("%s", out)
}

func comparisonEcho(t *testing.T, name string, source netip.Addr, dest netip.AddrPort) *rawSharedEcho {
	t.Helper()
	echo := &rawSharedEcho{
		nat:      nat.New(),
		failures: make(chan error, 1),
		inbounds: map[rawSharedFlow]string{{source, dest}: name},
	}
	t.Cleanup(func() {
		select {
		case err := <-echo.failures:
			t.Error(err)
		default:
		}
	})
	return echo
}

func checkLocalComparisonEcho(t *testing.T, source netip.Addr, dest netip.AddrPort, name string) {
	t.Helper()
	want := name + ":" + rawSharedPayload
	for _, network := range []string{"tcp", "udp"} {
		var localAddr net.Addr = &net.TCPAddr{IP: source.AsSlice()}
		if network == "udp" {
			localAddr = &net.UDPAddr{IP: source.AsSlice()}
		}
		conn, err := (&net.Dialer{Timeout: 3 * time.Second, LocalAddr: localAddr}).DialContext(t.Context(), network, dest.String())
		rawSharedMust(t, "dial local comparison "+network, err)
		rawSharedMust(t, "set local comparison deadline", conn.SetDeadline(time.Now().Add(3*time.Second)))
		_, err = io.WriteString(conn, rawSharedPayload)
		rawSharedMust(t, "write local comparison "+network, err)
		buf := make([]byte, len(want))
		if network == "tcp" {
			_, err = io.ReadFull(conn, buf)
		} else {
			var n int
			n, err = conn.Read(buf)
			buf = buf[:n]
		}
		rawSharedMust(t, "read local comparison "+network, err)
		if string(buf) != want {
			t.Fatalf("local %s returned %q, want %q", network, buf, want)
		}
		rawSharedMust(t, "close local comparison socket", conn.Close())
	}
}

func setupLocalComparisonUplink(t *testing.T, iface string, source, gateway netip.Addr) error {
	t.Helper()
	const peerName = "up-peer0"
	peerNamespace, err := newTCNamespace()
	if err != nil {
		return fmt.Errorf("create local comparison gateway namespace: %w", err)
	}
	t.Cleanup(func() { rawSharedMust(t, "close local comparison gateway namespace", peerNamespace.Close()) })
	peerNS, err := netns.GetFromPath(peerNamespace.Path())
	if err != nil {
		return fmt.Errorf("open local comparison gateway namespace: %w", err)
	}
	defer peerNS.Close()
	if err := netlink.LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: iface}, PeerName: peerName, PeerNamespace: netlink.NsFd(peerNS),
	}); err != nil {
		return fmt.Errorf("create local comparison veth: %w", err)
	}
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("find local comparison uplink: %w", err)
	}
	if err := addressRawSharedLink(link, netip.PrefixFrom(source, 24)); err != nil {
		return fmt.Errorf("address local comparison uplink: %w", err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring local comparison uplink up: %w", err)
	}
	if err := bindInNamespace(peerNamespace.Path(), func() error {
		loopback, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetUp(loopback); err != nil {
			return err
		}
		peer, err := netlink.LinkByName(peerName)
		if err != nil {
			return err
		}
		if err := addressRawSharedLink(peer, netip.PrefixFrom(gateway, 24)); err != nil {
			return err
		}
		return netlink.LinkSetUp(peer)
	}); err != nil {
		return fmt.Errorf("configure local comparison gateway: %w", err)
	}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Gw: gateway.AsSlice()}); err != nil {
		return fmt.Errorf("route local comparison traffic through gateway: %w", err)
	}
	return nil
}

func createComparisonCgroup() (string, error) {
	path := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("mihomo-compare-%d", os.Getpid()))
	if err := os.Mkdir(path, 0o755); err != nil {
		return "", err
	}
	return path, nil
}

func joinComparisonCgroup(path string) error {
	if path == "" {
		return errors.New("dedicated cgroup path is missing")
	}
	return os.WriteFile(filepath.Join(path, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o644)
}

func socketAssignUnavailable(err error) bool {
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		return true
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "bpf_sk_assign") &&
		(strings.Contains(text, "unsupported") || strings.Contains(text, "not supported") || strings.Contains(text, "unavailable"))
}

func localCgroupUnavailable(err error) bool {
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		return true
	}
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "cgroup") &&
		(strings.Contains(text, "unavailable") || strings.Contains(text, "unsupported") || strings.Contains(text, "not supported"))
}

func checkSharedComparisonEcho(t *testing.T, client *tcNamespace, source netip.Addr, dest netip.AddrPort, name string) {
	t.Helper()
	want := name + ":" + rawSharedPayload
	for _, network := range []string{"tcp", "udp"} {
		conn := dialRawShared(t, client, network, source, dest, 3*time.Second)
		_, err := io.WriteString(conn, rawSharedPayload)
		rawSharedMust(t, "write shared comparison "+network, err)
		buf := make([]byte, len(want))
		if network == "tcp" {
			_, err = io.ReadFull(conn, buf)
		} else {
			var n int
			n, err = conn.Read(buf)
			buf = buf[:n]
		}
		rawSharedMust(t, "read shared comparison "+network, err)
		if string(buf) != want {
			t.Fatalf("shared %s returned %q, want %q", network, buf, want)
		}
		rawSharedMust(t, "close shared comparison socket", conn.Close())
	}
}

func measureComparisonEcho(t *testing.T, roundTrip func()) {
	t.Helper()
	deadline := time.Now().Add(250 * time.Millisecond)
	count := 0
	start := time.Now()
	for time.Now().Before(deadline) {
		roundTrip()
		count++
	}
	t.Logf("250ms TCP+UDP echo microbench: %d paired round trips in %s", count, time.Since(start).Round(time.Millisecond))
}
