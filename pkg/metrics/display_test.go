package metrics

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ogpourya/iploop/pkg/proxy"
	"github.com/ogpourya/iploop/pkg/server"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestDisplayRenderAndStop(t *testing.T) {
	r := proxy.NewRotator(proxy.RotationSequential, false, 1)
	p, _ := proxy.NewProxy("socks5://127.0.0.1:1080")
	r.AddProxy(p)
	stats := &server.Stats{}
	stats.TotalRequests.Add(7)
	stats.SuccessRequests.Add(5)
	stats.FailedRequests.Add(2)
	stats.ActiveConns.Add(1)

	out := &lockedBuffer{}
	d := NewDisplay(r, stats)
	d.out = out
	d.render()
	line := out.String()
	for _, want := range []string{"reqs:7", "ok:5", "fail:2", "active:1", "proxies:1/1"} {
		if !strings.Contains(line, want) {
			t.Fatalf("render %q missing %q", line, want)
		}
	}

	d.Start()
	deadline := time.Now().Add(3 * time.Second)
	for out.String() == line && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if out.String() == line {
		t.Fatal("ticker never rendered after Start")
	}
	d.Stop()
	d.Stop() // second stop must not panic (closed channel)
	time.Sleep(300 * time.Millisecond)
	s1 := out.String()
	time.Sleep(300 * time.Millisecond)
	if out.String() != s1 {
		t.Fatal("display kept rendering after Stop")
	}
}

func TestDisplayNoCallbackOnAllDead(t *testing.T) {
	// All-dead exit is main's job now; the display must just render counts
	// and never block or exit. Zero proxies alive renders proxies:0/1.
	r := proxy.NewRotator(proxy.RotationSequential, true, 1)
	p, _ := proxy.NewProxy("socks5://127.0.0.1:1080")
	r.AddProxy(p)
	r.MarkDead(p)
	out := &lockedBuffer{}
	d := NewDisplay(r, &server.Stats{})
	d.out = out
	d.render() // must return normally
	if !strings.Contains(out.String(), "proxies:0/1") {
		t.Fatalf("render = %q", out.String())
	}
}
