package xray

import (
	"encoding/hex"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestFindFreePortFallbackMarksUsed(t *testing.T) {
	used := make(map[int]struct{}, 20000)
	for p := 10000; p < 30000; p++ {
		used[p] = struct{}{}
	}
	port, err := findFreePort(used)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := used[port]; !ok {
		t.Fatalf("fallback port %d not marked used (duplicate hand-out possible)", port)
	}
	port2, err := findFreePort(used)
	if err != nil {
		t.Fatal(err)
	}
	if port2 == port {
		t.Fatalf("fallback handed out same port %d twice", port)
	}
}

func TestPinnedXrayChecksumsPresent(t *testing.T) {
	if len(pinnedXrayVersion) < 2 || pinnedXrayVersion[0] != 'v' {
		t.Fatalf("pinnedXrayVersion = %q, want a pinned vX.Y.Z release", pinnedXrayVersion)
	}
	for _, arch := range []string{"64", "arm64-v8a", "32", "arm32-v7a"} {
		sum, ok := pinnedXraySHA256[arch]
		if !ok {
			t.Fatalf("no pinned checksum for arch %q", arch)
		}
		b, err := hex.DecodeString(sum)
		if err != nil || len(b) != 32 {
			t.Fatalf("arch %q checksum %q not a sha256 hex", arch, sum)
		}
	}
}

func TestCrashLoopGivesUp(t *testing.T) {
	realXrayBin(t)

	m := NewManager()
	m.restartBackoff = 10 * time.Millisecond
	m.crashLimit = 2
	m.crashWindow = time.Hour
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#crashloop")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := m.AddOutbound(ob)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	defer m.StopAll()

	addr := net.JoinHostPort("127.0.0.1", fmt.Sprint(inst.Port))
	waitUp := func() {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
				c.Close()
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("port never came up")
	}
	// Initial process + 2 restarts = kill 3 times; the 3rd crash exceeds
	// crashLimit=2 fast crashes, so supervision must stop for good.
	// Restart detection watches batch identity, not port-down polls (with a
	// 10ms backoff the down window is shorter than a dial poll cycle).
	for i := 0; i < 3; i++ {
		waitUp()
		batches := m.batchesSnapshot()
		if len(batches) != 1 {
			t.Fatalf("cycle %d: batches = %d, want 1", i, len(batches))
		}
		old := batches[0]
		if err := old.cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			deadline := time.Now().Add(10 * time.Second)
			for {
				now := m.batchesSnapshot()
				if len(now) == 1 && now[0] != old {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("cycle %d: no restarted batch appeared", i)
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
	}
	time.Sleep(800 * time.Millisecond)
	if c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("port came back after crash limit: restart loop is unbounded")
	}
	if n := len(m.batchesSnapshot()); n != 0 {
		t.Fatalf("batches after give-up = %d, want 0", n)
	}
}
