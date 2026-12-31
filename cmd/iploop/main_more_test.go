package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ogpourya/iploop/pkg/proxy"
	"github.com/ogpourya/iploop/pkg/xray"
)

func TestClassifyUppercaseScheme(t *testing.T) {
	link := "VLESS://uuid@host:443?security=tls&type=tcp#t"
	got, p, err := classify(link)
	if err != nil || got != link || p != nil {
		t.Fatalf("uppercase vless: link=%q p=%v err=%v", got, p, err)
	}
}

func TestWatchAllDeadSustainedWindowResets(t *testing.T) {
	oldInterval := watchCheckInterval
	watchCheckInterval = 5 * time.Millisecond
	defer func() { watchCheckInterval = oldInterval }()

	r := proxy.NewRotator(proxy.RotationSequential, true, 1)
	r.SetReviveDelay(60 * time.Millisecond)
	p := mustP(t, "socks5://127.0.0.1:1")
	r.AddProxy(p)
	r.MarkDead(p)
	fired := make(chan struct{}, 1)
	go watchAllDead(r, true, func() { fired <- struct{}{} })

	time.Sleep(20 * time.Millisecond) // inside the sustained window
	r.MarkAlive(p)
	select {
	case <-fired:
		t.Fatal("fired for a brief all-dead blip that recovered inside the window")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestReloaderApplyPlain(t *testing.T) {
	r := proxy.NewRotator(proxy.RotationSequential, false, 1)
	var mgr atomic.Pointer[xray.Manager]
	rl := &reloader{rotator: r, mgr: &mgr}

	ok := rl.apply([]string{"socks5://127.0.0.1:1111", "bogus line", "# comment"})
	if !ok {
		t.Fatal("plain apply returned false")
	}
	if r.Count() != 1 {
		t.Fatalf("after apply count=%d, want 1 (invalid lines skipped)", r.Count())
	}
	got, _ := r.Next()
	if got.Address() != "127.0.0.1:1111" {
		t.Fatalf("rotator has %s, want the applied proxy", got.Address())
	}

	ok = rl.apply([]string{"socks5://127.0.0.1:2222"})
	if !ok || r.Count() != 1 {
		t.Fatalf("replace apply ok=%v count=%d", ok, r.Count())
	}
	got, _ = r.Next()
	if got.Address() != "127.0.0.1:2222" {
		t.Fatalf("after replace rotator has %s, want new proxy only", got.Address())
	}
}

func TestReloaderApplyXrayChange(t *testing.T) {
	if _, err := exec.LookPath("xray"); err != nil {
		t.Skip("no local xray binary; skipping xray reload integration")
	}
	r := proxy.NewRotator(proxy.RotationSequential, false, 1)
	var mgr atomic.Pointer[xray.Manager]
	oldMgr := xray.NewManager()
	mgr.Store(oldMgr)
	rl := &reloader{rotator: r, mgr: &mgr}

	ok := rl.apply([]string{"trojan://pw@127.0.0.1:443?security=tls#reloaded"})
	if !ok {
		t.Fatal("xray apply returned false")
	}
	defer func() {
		if m := mgr.Load(); m != nil {
			m.StopAll()
		}
	}()
	if mgr.Load() == oldMgr || mgr.Load() == nil {
		t.Fatal("manager pointer not swapped to the new manager")
	}
	if r.Count() != 1 {
		t.Fatalf("rotator count=%d, want 1 local xray proxy", r.Count())
	}
	if len(rl.fileXray) != 1 || len(rl.locals) != 1 {
		t.Fatalf("state after apply: fileXray=%d locals=%d, want 1/1", len(rl.fileXray), len(rl.locals))
	}
}

func TestFileStampPollLogsErrorOnce(t *testing.T) {
	var buf bytes.Buffer
	stamp := fileStamp{errOut: &buf}
	missing := filepath.Join(t.TempDir(), "nope.txt")
	apply := func([]string) bool { return true }
	for i := 0; i < 3; i++ {
		if stamp.poll(missing, apply) {
			t.Fatal("poll on missing file returned true")
		}
	}
	lines := strings.Count(strings.TrimSpace(buf.String()), "\n") + 1
	if buf.Len() == 0 || lines != 1 {
		t.Fatalf("3 identical poll errors logged %d lines (%q), want 1", lines, buf.String())
	}
}

func TestWatchProxyFileSeesChangeAfterStartupStamp(t *testing.T) {
	old := watchFileInterval
	watchFileInterval = 10 * time.Millisecond
	defer func() { watchFileInterval = old }()

	dir := t.TempDir()
	path := filepath.Join(dir, "proxies.txt")
	if err := os.WriteFile(path, []byte("socks5://127.0.0.1:1111\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	initial, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("socks5://127.0.0.1:2222\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := proxy.NewRotator(proxy.RotationSequential, false, 1)
	var mgr atomic.Pointer[xray.Manager]
	rl := &reloader{rotator: r, mgr: &mgr, ctx: ctx}
	done := make(chan struct{})
	go func() {
		watchProxyFile(ctx, path, rl, initial)
		close(done)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		p, err := r.Next()
		if err == nil && p.Address() == "127.0.0.1:2222" {
			cancel()
			select {
			case <-done:
				return
			case <-time.After(time.Second):
				t.Fatal("watchProxyFile did not stop after cancel")
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("change made after the startup stamp was never applied")
}

func TestReloaderApplyRejectsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var mgr atomic.Pointer[xray.Manager]
	r := proxy.NewRotator(proxy.RotationSequential, false, 1)
	rl := &reloader{rotator: r, mgr: &mgr, ctx: ctx, errOut: &bytes.Buffer{}}
	if rl.apply([]string{"socks5://127.0.0.1:1111"}) {
		t.Fatal("apply with canceled context returned true")
	}
	if r.Count() != 0 {
		t.Fatalf("rotator count = %d, want 0", r.Count())
	}
}

func TestReloaderDropLocalsRemovesLostBatch(t *testing.T) {
	m := xray.NewManager()
	var mgr atomic.Pointer[xray.Manager]
	mgr.Store(m)
	plain := mustP(t, "socks5://127.0.0.1:1111")
	l1 := mustP(t, "socks5://127.0.0.1:2222")
	l2 := mustP(t, "socks5://127.0.0.1:3333")
	r := proxy.NewRotator(proxy.RotationSequential, true, 1)
	r.ReplaceAll([]*proxy.Proxy{plain, l1, l2})
	rl := &reloader{
		rotator:   r,
		mgr:       &mgr,
		flagPlain: []*proxy.Proxy{plain},
		locals:    []*proxy.Proxy{l1, l2},
	}
	rl.dropLocals(m, []int{2222})
	if len(rl.locals) != 1 || rl.locals[0].Port != "3333" {
		t.Fatalf("locals after drop = %v, want only 3333", rl.locals)
	}
	if r.Count() != 2 {
		t.Fatalf("rotator count = %d, want 2", r.Count())
	}
	// A stale manager must not change the current reloader state.
	newM := xray.NewManager()
	mgr.Store(newM)
	rl.dropLocals(m, []int{3333})
	if len(rl.locals) != 1 {
		t.Fatal("stale manager removed a current local proxy")
	}
}

func TestReloaderLogOnceDedupesApplyError(t *testing.T) {
	var buf bytes.Buffer
	rl := &reloader{errOut: &buf}
	rl.logOnce("proxy file reload: xray restart failed: %v (keeping current proxies)", errors.New("boom"))
	rl.logOnce("proxy file reload: xray restart failed: %v (keeping current proxies)", errors.New("boom"))
	lines := strings.Count(strings.TrimSpace(buf.String()), "\n") + 1
	if lines != 1 {
		t.Fatalf("identical apply errors logged %d lines (%q), want 1", lines, buf.String())
	}
}

func TestWatchXrayLostRemovesAbandonedLocals(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "xray")
	script := `#!/usr/bin/env python3
import json, os, socket, sys
args = sys.argv[1:]
fail = os.environ["FAIL_FILE"]
if "-test" in args:
    sys.exit(0)
if os.path.exists(fail):
    sys.exit(1)
port = json.load(open(args[args.index("-c") + 1]))["inbounds"][0]["port"]
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen()
s.settimeout(0.05)
while True:
    try:
        c, _ = s.accept()
        c.close()
    except socket.timeout:
        pass
    if os.path.exists(fail):
        sys.exit(1)
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	failFile := filepath.Join(dir, "fail")
	t.Setenv("FAIL_FILE", failFile)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	m := xray.NewManager()
	ob, err := xray.ParseLink("trojan://pw@127.0.0.1:443?security=tls#lost")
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

	var mgr atomic.Pointer[xray.Manager]
	mgr.Store(m)
	plain := mustP(t, "socks5://127.0.0.1:1111")
	local := mustP(t, "socks5://"+net.JoinHostPort("127.0.0.1", strconv.Itoa(inst.Port)))
	r := proxy.NewRotator(proxy.RotationSequential, true, 1)
	r.ReplaceAll([]*proxy.Proxy{plain, local})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rl := &reloader{
		rotator:   r,
		mgr:       &mgr,
		flagPlain: []*proxy.Proxy{plain},
		locals:    []*proxy.Proxy{local},
		ctx:       ctx,
	}
	done := make(chan struct{})
	go func() {
		watchXrayLost(ctx, rl)
		close(done)
	}()
	if err := os.WriteFile(failFile, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if r.Count() == 1 {
			cancel()
			<-done
			if len(rl.locals) != 0 {
				t.Fatalf("locals not cleared after lost batch: %v", rl.locals)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	<-done
	t.Fatal("watchXrayLost did not remove the abandoned batch's local proxy")
}

func TestReloaderRestartsWhenLocalMissing(t *testing.T) {
	if _, err := exec.LookPath("xray"); err != nil {
		t.Skip("no local xray binary; skipping xray reload integration")
	}
	r := proxy.NewRotator(proxy.RotationSequential, false, 1)
	var mgr atomic.Pointer[xray.Manager]
	oldMgr := xray.NewManager()
	mgr.Store(oldMgr)
	fakeLocal, err := proxy.NewProxy("socks5://127.0.0.1:29999")
	if err != nil {
		t.Fatal(err)
	}
	link := "trojan://pw@127.0.0.1:443?security=tls#reloaded"
	rl := &reloader{
		rotator:  r,
		mgr:      &mgr,
		fileXray: []string{link},
		locals:   []*proxy.Proxy{fakeLocal}, // fronts nothing: mgr has no instances
	}
	if !rl.apply([]string{link}) {
		t.Fatal("apply with dead local returned false, want restart")
	}
	defer func() {
		if m := mgr.Load(); m != nil {
			m.StopAll()
		}
	}()
	if mgr.Load() == oldMgr {
		t.Fatal("manager not swapped: dead local did not trigger restart")
	}
	if len(rl.locals) != 1 || rl.locals[0].Port == "29999" {
		t.Fatalf("locals after restart = %v, want the real xray local", rl.locals)
	}
}
