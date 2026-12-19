//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"bufio"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	ECommon "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
)

// IPv4 neighbor solicitation runs before the shared reply reaches TC egress.
// Without an on-link announcement policy, Linux can use the reply's still
// untranslated loopback token as the ARP sender, which ordinary clients reject.
type sharedARPRuntime struct {
	sharedKernelRuntime
	mu     sync.Mutex
	leases map[int]*sharedARPLease
}

const sharedARPAll = "/proc/sys/net/ipv4/conf/all/arp_announce"

func sharedARPPath(name string) string {
	return "/proc/sys/net/ipv4/conf/" + name + "/arp_announce"
}

func (r *sharedARPRuntime) Reconcile(names []string, hosts []netip.Addr) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, name := range names {
		link, err := netlink.LinkByName(name)
		if err != nil {
			var missing netlink.LinkNotFoundError
			if errors.As(err, &missing) {
				continue // sing-ebpf waits for configured links that do not exist yet.
			}
			return errors.Join(err, r.releaseDetached())
		}
		attrs := link.Attrs()
		if ECommon.ClassifyTCLinkFraming(attrs.EncapType, len(attrs.HardwareAddr)) != ECommon.TCLinkFramingEthernet {
			continue // Let the underlying runtime diagnose an unsupported link.
		}
		if err = r.ensureARPAnnounce(attrs.Index, attrs.Name); err != nil {
			return errors.Join(fmt.Errorf("set shared packet-rewrite ARP announcement on %s: %w", name, err), r.releaseDetached())
		}
	}
	return errors.Join(r.sharedKernelRuntime.Reconcile(names, hosts), r.releaseDetached())
}

func (r *sharedARPRuntime) HealthCheck(names []string, hosts []netip.Addr) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	healthy, err := r.sharedKernelRuntime.HealthCheck(names, hosts)
	if !healthy || err != nil {
		return healthy, err
	}
	for _, attachment := range r.AttachmentDiagnostics() {
		ready, err := sharedARPAnnounceReady(sharedARPPath(attachment.InterfaceName))
		if !ready || err != nil {
			return false, err
		}
	}
	return true, nil
}

func (r *sharedARPRuntime) ensureARPAnnounce(index int, name string) error {
	path := sharedARPPath(name)
	global, err := readSharedARPMode(sharedARPAll)
	if err != nil || global != "0" {
		return err // Linux uses the stronger of the all and interface settings.
	}
	key := "@mihomo-arp-announce/" + strconv.Itoa(index)
	lease, err := acquireSharedARPLease(key, path, r.leases[index])
	if err != nil {
		return err
	}
	if lease != nil {
		if r.leases == nil {
			r.leases = make(map[int]*sharedARPLease)
		}
		r.leases[index] = lease
	}
	return nil
}

func (r *sharedARPRuntime) releaseDetached() error {
	if len(r.leases) == 0 {
		return nil
	}
	attachments := r.AttachmentDiagnostics()
	return r.releaseARPLeases(func(index int) bool {
		for _, attachment := range attachments {
			if attachment.InterfaceIndex == index {
				return true
			}
		}
		return false
	})
}

func (r *sharedARPRuntime) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return errors.Join(r.sharedKernelRuntime.Close(), r.releaseARPLeases(nil))
}

func (r *sharedARPRuntime) releaseARPLeases(keep func(int) bool) error {
	var releaseErr error
	for index, lease := range r.leases {
		if keep != nil && keep(index) {
			continue
		}
		// A link can be removed or renamed while the attachment is active.
		// Never write by its former name, which may now refer to another link.
		link, err := netlink.LinkByIndex(index)
		if err == nil {
			err = lease.release(sharedARPPath(link.Attrs().Name))
		} else {
			var missing netlink.LinkNotFoundError
			if errors.As(err, &missing) {
				err = nil
			}
			err = errors.Join(err, lease.conn.Close())
		}
		releaseErr = errors.Join(releaseErr, err)
		delete(r.leases, index)
	}
	return releaseErr
}

func sharedARPAnnounceReady(path string) (bool, error) {
	mode, err := readSharedARPMode(sharedARPAll)
	if err != nil || mode != "0" {
		return err == nil, err
	}
	mode, err = readSharedARPMode(path)
	return err == nil && mode != "0", err
}

func readSharedARPMode(path string) (string, error) {
	value, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	mode := strings.TrimSpace(string(value))
	switch mode {
	case "0", "1", "2":
		return mode, nil
	default:
		return "", fmt.Errorf("unexpected ARP announcement mode %q at %s", mode, path)
	}
}

// Abstract Unix sockets are scoped to the kernel network namespace. A short
// lock serializes changes; leases carry the obligation to restore zero across
// overlapping processes without leaving lock files or a persistent registry.
type sharedARPLease struct {
	key     string
	conn    *net.UnixConn
	restore bool
}

func bindSharedARPSocket(name string) (*net.UnixConn, error) {
	return net.ListenUnixgram("unixgram", &net.UnixAddr{Name: name, Net: "unixgram"})
}

func lockSharedARPLease(key string) (*net.UnixConn, error) {
	deadline := time.Now().Add(5 * time.Second)
	for {
		lock, err := bindSharedARPSocket(key + "/lock")
		if !errors.Is(err, unix.EADDRINUSE) || !time.Now().Before(deadline) {
			return lock, err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func acquireSharedARPLease(key, path string, previous *sharedARPLease) (*sharedARPLease, error) {
	lock, err := lockSharedARPLease(key)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	mode, err := readSharedARPMode(path)
	if err != nil {
		return nil, err
	}
	if previous != nil && (mode != "0" || previous.restore) {
		if mode == "0" {
			err = os.WriteFile(path, []byte("1"), 0o644)
		}
		return previous, err
	}
	if mode == "2" {
		return nil, nil // An operator-selected stronger mode needs no lease.
	}
	prefix := key + "/lease/"
	restore := mode == "0"
	if !restore {
		// If procfs cannot enumerate leases, conservatively never restore a
		// value this process did not change.
		_, restore, _ = scanSharedARPLeases(prefix)
	}
	name := fmt.Sprintf("%s%t/%s", prefix, restore, rand.Text())
	conn, err := bindSharedARPSocket(name)
	if err != nil {
		return nil, err
	}
	if mode == "0" {
		if err = os.WriteFile(path, []byte("1"), 0o644); err != nil {
			return nil, errors.Join(err, conn.Close())
		}
	}
	if previous != nil {
		_ = previous.conn.Close()
	}
	return &sharedARPLease{key: key, conn: conn, restore: restore}, nil
}

func (l *sharedARPLease) release(path string) error {
	if !l.restore {
		return l.conn.Close()
	}
	lock, err := lockSharedARPLease(l.key)
	if err != nil {
		return errors.Join(err, l.conn.Close())
	}
	defer lock.Close()
	// Withdraw our claim before dropping the lock, so concurrent departures
	// cannot each observe a peer and both leave the setting behind.
	if err := l.conn.Close(); err != nil {
		return err
	}
	peers, _, err := scanSharedARPLeases(l.key + "/lease/")
	if err != nil || peers {
		return err
	}
	mode, err := readSharedARPMode(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || mode != "1" {
		return err // Never undo a stronger policy written by the operator.
	}
	return os.WriteFile(path, []byte("0"), 0o644)
}

func scanSharedARPLeases(prefix string) (peers, restore bool, err error) {
	f, err := os.Open("/proc/thread-self/net/unix")
	if err != nil {
		return false, false, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		name := line[strings.LastIndexByte(line, ' ')+1:]
		if strings.HasPrefix(name, prefix) {
			peers = true
			if strings.HasPrefix(name[len(prefix):], "true/") {
				return true, true, nil
			}
		}
	}
	return peers, false, scanner.Err()
}
