//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestSharedARPLeaseKeepsOnLinkAnnouncementsUntilLastRelease(t *testing.T) {
	for _, tc := range []struct {
		name, original, override, final string
	}{
		{"restore default", "0", "", "0"},
		{"preserve configured on-link mode", "1", "", "1"},
		{"preserve operator override", "0", "2", "2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "arp_announce")
			setMode := func(mode string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(mode), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			checkMode := func(want string) {
				t.Helper()
				if got, err := readSharedARPMode(path); err != nil || got != want {
					t.Fatalf("arp_announce = %q, %v; want %q", got, err, want)
				}
			}
			key := "@mihomo-test-arp/" + rand.Text()
			setMode(tc.original)
			first, err := acquireSharedARPLease(key, path, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer first.conn.Close()
			second, err := acquireSharedARPLease(key, path, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer second.conn.Close()
			checkMode("1")
			if err = first.release(path); err != nil {
				t.Fatal(err)
			}
			checkMode("1")
			if tc.override != "" {
				setMode(tc.override)
			}
			if err = second.release(path); err != nil {
				t.Fatal(err)
			}
			checkMode(tc.final)
		})
	}
}
