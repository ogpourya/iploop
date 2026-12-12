package main

import (
	"os/exec"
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

func TestApplyProxyLinesPlain(t *testing.T) {
	r := proxy.NewRotator(proxy.RotationSequential, false, 1)
	var mgr atomic.Pointer[xray.Manager]
	var fileXray []string
	var locals []*proxy.Proxy

	ok := applyProxyLines(
		[]string{"socks5://127.0.0.1:1111", "bogus line", "# comment"},
		r, &mgr, nil, nil, &fileXray, &locals, false)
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

	ok = applyProxyLines([]string{"socks5://127.0.0.1:2222"}, r, &mgr, nil, nil, &fileXray, &locals, false)
	if !ok || r.Count() != 1 {
		t.Fatalf("replace apply ok=%v count=%d", ok, r.Count())
	}
	got, _ = r.Next()
	if got.Address() != "127.0.0.1:2222" {
		t.Fatalf("after replace rotator has %s, want new proxy only", got.Address())
	}
}

func TestApplyProxyLinesXrayChange(t *testing.T) {
	if _, err := exec.LookPath("xray"); err != nil {
		t.Skip("no local xray binary; skipping xray reload integration")
	}
	r := proxy.NewRotator(proxy.RotationSequential, false, 1)
	var mgr atomic.Pointer[xray.Manager]
	oldMgr := xray.NewManager()
	mgr.Store(oldMgr)
	var fileXray []string
	var locals []*proxy.Proxy

	ok := applyProxyLines(
		[]string{"trojan://pw@127.0.0.1:443?security=tls#reloaded"},
		r, &mgr, nil, nil, &fileXray, &locals, false)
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
	if len(fileXray) != 1 || len(locals) != 1 {
		t.Fatalf("state after apply: fileXray=%d locals=%d, want 1/1", len(fileXray), len(locals))
	}
}
