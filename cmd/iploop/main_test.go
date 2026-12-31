package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ogpourya/iploop/pkg/proxy"
)

func TestClassify(t *testing.T) {
	link, p, err := classify("  ")
	if err != nil || link != "" || p != nil {
		t.Fatalf("blank: %q %v %v", link, p, err)
	}
	link, p, err = classify("# comment")
	if err != nil || link != "" || p != nil {
		t.Fatalf("comment: %q %v %v", link, p, err)
	}
	link, p, err = classify("socks5://127.0.0.1:1080")
	if err != nil || link != "" || p == nil {
		t.Fatalf("plain: link=%q p=%v err=%v", link, p, err)
	}
	vless := "vless://uuid@host:443?security=tls&type=tcp#t"
	link, p, err = classify(vless)
	if err != nil || link != vless || p != nil {
		t.Fatalf("vless: link=%q p=%v err=%v", link, p, err)
	}
	if _, _, err := classify("vless://host:443#missing-id"); err == nil {
		t.Fatal("invalid vless (no id): want error")
	}
	if _, _, err := classify("ftp://host:21"); err == nil {
		t.Fatal("ftp proxy: want error")
	}
}

func TestXraySetEqual(t *testing.T) {
	if !xraySetEqual([]string{"a", "b"}, []string{"b", "a"}) {
		t.Fatal("same set different order should be equal")
	}
	if xraySetEqual([]string{"a", "a"}, []string{"a", "b"}) {
		t.Fatal("duplicate-count mismatch should differ")
	}
	if xraySetEqual([]string{"a"}, []string{"a", "b"}) {
		t.Fatal("length mismatch should differ")
	}
	if !xraySetEqual(nil, nil) {
		t.Fatal("nil set should equal nil set")
	}
}

func TestJoinProxies(t *testing.T) {
	a := mustP(t, "socks5://127.0.0.1:1")
	b := mustP(t, "socks5://127.0.0.1:2")
	got := joinProxies(nil, []*proxy.Proxy{a}, []*proxy.Proxy{b}, nil)
	if len(got) != 2 || got[0] != a || got[1] != b {
		t.Fatalf("joinProxies = %v", got)
	}
	if len(joinProxies()) != 0 {
		t.Fatal("no groups should give empty")
	}
}

func mustP(t *testing.T, u string) *proxy.Proxy {
	t.Helper()
	p, err := proxy.NewProxy(u)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRedactProxyForLog(t *testing.T) {
	got := redactProxyForLog("socks5://alice:s3cret-password@127.0.0.1:1080")
	if strings.Contains(got, "s3cret-password") || strings.Contains(got, "alice") {
		t.Fatalf("redact leaked credentials: %q", got)
	}
	if !strings.Contains(got, "127.0.0.1:1080") {
		t.Fatalf("redact lost host:port: %q", got)
	}
	got = redactProxyForLog("total garbage :: not a url")
	if strings.Contains(got, "garbage") {
		t.Fatalf("redact echoed garbage input: %q", got)
	}
}

func TestRedactProxyForLogHidesXrayPayloads(t *testing.T) {
	vm := "vmess://eyJhZGQiOiJzZWNyZXQiLCJpZCI6InNlY3JldCJ9"
	if got := redactProxyForLog(vm); strings.Contains(got, "eyJ") || strings.Contains(got, "secret") {
		t.Fatalf("vmess payload leaked in log: %q", got)
	}
	legacySS := "ss://YWVzLTI1Ni1nY206c2VjcmV0QGV4YW1wbGUuY29tOjQ0Mw=="
	if got := redactProxyForLog(legacySS); strings.Contains(got, "YWVz") || strings.Contains(got, "c2VjcmV0") {
		t.Fatalf("legacy ss payload leaked in log: %q", got)
	}
	if got := redactProxyForLog("trojan://my-secret-password"); strings.Contains(got, "my-secret-password") {
		t.Fatalf("misplaced xray credential leaked in log: %q", got)
	}
}

func TestAllProxiesDead(t *testing.T) {
	r := proxy.NewRotator(proxy.RotationSequential, true, 1)
	if allProxiesDead(r, true) {
		t.Fatal("empty rotator is not 'all dead'")
	}
	p1 := mustP(t, "socks5://127.0.0.1:1")
	p2 := mustP(t, "socks5://127.0.0.1:2")
	r.AddProxy(p1)
	r.AddProxy(p2)
	if allProxiesDead(r, true) {
		t.Fatal("alive proxies reported dead")
	}
	r.MarkDead(p1)
	if allProxiesDead(r, true) {
		t.Fatal("one alive reported all dead")
	}
	r.MarkDead(p2)
	if !allProxiesDead(r, true) {
		t.Fatal("all dead + skipDead should be true")
	}
	if allProxiesDead(r, false) {
		t.Fatal("skipDead=false must never trigger all-dead exit")
	}
}

func TestWatchAllDeadFires(t *testing.T) {
	old := watchCheckInterval
	watchCheckInterval = 10 * time.Millisecond
	defer func() { watchCheckInterval = old }()

	r := proxy.NewRotator(proxy.RotationSequential, true, 1)
	r.SetReviveDelay(30 * time.Millisecond)
	p := mustP(t, "socks5://127.0.0.1:1")
	r.AddProxy(p)
	r.MarkDead(p)
	fired := make(chan struct{}, 1)
	go watchAllDead(r, true, func() { fired <- struct{}{} })
	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("watchAllDead never fired for all-dead rotator")
	}

	r2 := proxy.NewRotator(proxy.RotationSequential, true, 1)
	r2.AddProxy(mustP(t, "socks5://127.0.0.1:9"))
	fired2 := make(chan struct{}, 1)
	go watchAllDead(r2, true, func() { fired2 <- struct{}{} })
	select {
	case <-fired2:
		t.Fatal("watchAllDead fired while a proxy is alive")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestWatchAllDeadContextStops(t *testing.T) {
	old := watchCheckInterval
	watchCheckInterval = 5 * time.Millisecond
	defer func() { watchCheckInterval = old }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watchAllDeadContext(ctx, proxy.NewRotator(proxy.RotationSequential, true, 1), true, func() {
			t.Error("onDead fired after context cancel")
		})
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watchAllDeadContext did not stop on cancel")
	}
}

func TestWatchAllDeadWaitsForActiveConn(t *testing.T) {
	old := watchCheckInterval
	watchCheckInterval = 5 * time.Millisecond
	defer func() { watchCheckInterval = old }()

	r := proxy.NewRotator(proxy.RotationSequential, true, 1)
	r.SetReviveDelay(40 * time.Millisecond)
	p := mustP(t, "socks5://127.0.0.1:1")
	r.AddProxy(p)
	r.MarkDead(p)
	var busy atomic.Bool
	busy.Store(true)
	fired := make(chan struct{}, 1)
	go watchAllDead(r, true, func() { fired <- struct{}{} }, busy.Load)

	select {
	case <-fired:
		t.Fatal("watchAllDead fired while a revival attempt was still active")
	case <-time.After(150 * time.Millisecond):
	}
	busy.Store(false)
	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("watchAllDead did not fire after the connection became idle and all-dead window elapsed")
	}
}

func TestReadLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.txt")
	os.WriteFile(path, []byte("a\n\n# c\nb\n"), 0o644)
	lines, err := readLines(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 4 || lines[0] != "a" || lines[3] != "b" {
		t.Fatalf("lines = %q", lines)
	}
	if _, err := readLines(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing file: want error")
	}
}

func TestFileStampPollDedupesReadError(t *testing.T) {
	var buf bytes.Buffer
	stamp := fileStamp{errOut: &buf}
	dir := t.TempDir()
	apply := func([]string) bool {
		t.Fatal("apply called for unreadable path")
		return false
	}
	for i := 0; i < 3; i++ {
		if stamp.poll(dir, apply) {
			t.Fatal("poll on directory returned true")
		}
	}
	lines := strings.Count(strings.TrimSpace(buf.String()), "\n") + 1
	if buf.Len() == 0 || lines != 1 {
		t.Fatalf("3 identical read errors logged %d lines (%q), want 1", lines, buf.String())
	}
}

func TestFileStampRetryUntilSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxies.txt")
	os.WriteFile(path, []byte("socks5://127.0.0.1:1\n"), 0o644)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	var s fileStamp
	s.mark(st)

	calls := 0
	apply := func(lines []string) bool {
		calls++
		return calls >= 3 // fail twice, then succeed
	}
	// Unchanged file: no apply.
	if s.poll(path, apply) {
		t.Fatal("unchanged file applied")
	}
	if calls != 0 {
		t.Fatalf("unchanged file called apply %d times", calls)
	}
	// Changed file: apply fails -> poll reports failure and must retry next time.
	os.WriteFile(path, []byte("socks5://127.0.0.1:2\n"), 0o644)
	// Ensure mtime differs even on coarse filesystems.
	os.Chtimes(path, time.Now().Add(time.Second), time.Now().Add(time.Second))
	if s.poll(path, apply) {
		t.Fatal("poll reported success while apply failed")
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
	if s.poll(path, apply) {
		t.Fatal("second poll should still be failing (2nd apply fails)")
	}
	if calls != 2 {
		t.Fatalf("failed reload was not retried: calls = %d, want 2", calls)
	}
	if !s.poll(path, apply) {
		t.Fatal("third poll (apply succeeds) should report success")
	}
	// Now stamped: no more applies.
	if s.poll(path, apply) {
		t.Fatal("applied again after success stamp")
	}
	if calls != 3 {
		t.Fatalf("calls = %d after stamp, want 3", calls)
	}
}
