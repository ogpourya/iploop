package proxy

import (
	"testing"
	"time"
)

func TestDedupDistinguishesCredentials(t *testing.T) {
	r := NewRotator(RotationSequential, false, 1)
	r.AddProxy(mustProxy(t, "http://alice:pw1@9.9.9.9:8080"))
	r.AddProxy(mustProxy(t, "http://bob:pw2@9.9.9.9:8080"))
	r.AddProxy(mustProxy(t, "http://alice:pw1@9.9.9.9:8080")) // exact dup
	r.AddProxy(mustProxy(t, "http://alice:pwX@9.9.9.9:8080")) // password differs
	if got := r.Count(); got != 3 {
		t.Fatalf("Count = %d, want 3 (creds are part of identity)", got)
	}
}

func TestReplaceAllPasswordChangeWins(t *testing.T) {
	r := NewRotator(RotationSequential, false, 1)
	r.AddProxy(mustProxy(t, "http://user:oldpw@9.9.9.9:8080"))
	r.ReplaceAll([]*Proxy{mustProxy(t, "http://user:newpw@9.9.9.9:8080")})
	p, err := r.Next()
	if err != nil {
		t.Fatal(err)
	}
	if p.Password != "newpw" {
		t.Fatalf("password after reload = %q, want newpw", p.Password)
	}
}

func TestAutoModeMovesOffDeadProxy(t *testing.T) {
	for _, skipDead := range []bool{false, true} {
		r := NewRotator(RotationSequential, skipDead, -1) // auto
		a := mustProxy(t, "socks5://1.1.1.1:1080")
		b := mustProxy(t, "socks5://2.2.2.2:1080")
		r.AddProxy(a)
		r.AddProxy(b)
		first, _ := r.Next()
		r.MarkDead(first)
		second, err := r.Next()
		if err != nil {
			t.Fatalf("skipDead=%v: %v", skipDead, err)
		}
		if second == first {
			t.Fatalf("skipDead=%v: auto mode returned the just-killed proxy %s", skipDead, first)
		}
		if second != b {
			t.Fatalf("skipDead=%v: got %s, want the survivor", skipDead, second)
		}
	}
}

func TestRequestsPerHonoredThenRotates(t *testing.T) {
	r := NewRotator(RotationSequential, false, 3)
	a := mustProxy(t, "socks5://1.1.1.1:1080")
	b := mustProxy(t, "socks5://2.2.2.2:1080")
	r.AddProxy(a)
	r.AddProxy(b)
	seq := make([]*Proxy, 0, 7)
	for i := 0; i < 7; i++ {
		p, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		seq = append(seq, p)
	}
	// a x3 (counter starts at 1 on pick), then b, ...
	if seq[0] != a || seq[1] != a || seq[2] != a {
		t.Fatalf("first 3 should stay on a: %v", seq[:3])
	}
	if seq[3] == a {
		t.Fatal("4th pick should have rotated to b")
	}
}

func TestRequestsPerDeadCurrentRotatesEarly(t *testing.T) {
	r := NewRotator(RotationSequential, false, 100)
	a := mustProxy(t, "socks5://1.1.1.1:1080")
	b := mustProxy(t, "socks5://2.2.2.2:1080")
	r.AddProxy(a)
	r.AddProxy(b)
	first, _ := r.Next()
	r.MarkDead(first)
	second, _ := r.Next()
	if second == first {
		t.Fatalf("dead current proxy returned again despite requests-per-proxy headroom")
	}
}

func TestRandomStrategyVisitsAll(t *testing.T) {
	r := NewRotator(RotationRandom, false, 1)
	want := map[*Proxy]bool{}
	for i := 0; i < 4; i++ {
		p := mustProxy(t, "socks5://10.0.0."+string(rune('1'+i))+":1080")
		r.AddProxy(p)
		want[p] = true
	}
	seen := map[*Proxy]bool{}
	for i := 0; i < 40; i++ {
		p, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		if !want[p] {
			t.Fatalf("random returned unknown proxy %s", p)
		}
		seen[p] = true
	}
	if len(seen) != 4 {
		t.Fatalf("random visited %d/4 proxies in 40 picks", len(seen))
	}
}

func TestDeadProxyRevivesAfterDelay(t *testing.T) {
	r := NewRotator(RotationSequential, true, 1)
	r.SetReviveDelay(30 * time.Millisecond)
	a := mustProxy(t, "socks5://1.1.1.1:1080")
	r.AddProxy(a)
	r.MarkDead(a)
	if _, err := r.Next(); err != ErrAllProxiesDead {
		t.Fatalf("just-dead: err = %v, want ErrAllProxiesDead", err)
	}
	time.Sleep(60 * time.Millisecond)
	p, err := r.Next()
	if err != nil {
		t.Fatalf("after revive delay: %v (proxy should be retried)", err)
	}
	if p != a {
		t.Fatalf("after revive delay: got %s", p)
	}
}

func TestRotatorMarkAliveReinstates(t *testing.T) {
	r := NewRotator(RotationSequential, true, 1)
	a := mustProxy(t, "socks5://1.1.1.1:1080")
	b := mustProxy(t, "socks5://2.2.2.2:1080")
	r.AddProxy(a)
	r.AddProxy(b)
	r.MarkDead(a)
	r.MarkAlive(a)
	seenA := false
	for i := 0; i < 4; i++ {
		p, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		if p == a {
			seenA = true
		}
	}
	if !seenA {
		t.Fatal("MarkAlive did not reinstate proxy into the skip-dead pool")
	}
}

func TestEmptyRotatorErrors(t *testing.T) {
	r := NewRotator(RotationSequential, false, 1)
	if _, err := r.Next(); err == nil {
		t.Fatal("empty rotator: want error")
	}
	if r.AliveCount() != 0 || r.Count() != 0 {
		t.Fatal("empty counts must be 0")
	}
}

func TestAllDeadRepeatedNextErrorsNotPanics(t *testing.T) {
	for _, strategy := range []RotationStrategy{RotationSequential, RotationRandom} {
		r := NewRotator(strategy, true, 1)
		a := mustProxy(t, "socks5://1.1.1.1:1080")
		r.AddProxy(a)
		r.MarkDead(a)
		for i := 0; i < 3; i++ {
			if _, err := r.Next(); err != ErrAllProxiesDead {
				t.Fatalf("strategy %v call %d: err=%v, want ErrAllProxiesDead", strategy, i, err)
			}
		}
	}
}

func TestUnknownStrategyErrors(t *testing.T) {
	r := NewRotator(RotationStrategy(99), false, 1)
	r.AddProxy(mustProxy(t, "socks5://1.1.1.1:1080"))
	if p, err := r.Next(); err == nil || p != nil {
		t.Fatalf("Next with unknown strategy = %v, %v; want nil, error", p, err)
	}
}

func TestDedupWithPipeCredentials(t *testing.T) {
	r := NewRotator(RotationSequential, false, 1)
	r.AddProxy(mustProxy(t, "http://a%7Cb:c@127.0.0.1:8080"))
	r.AddProxy(mustProxy(t, "http://a:b%7Cc@127.0.0.1:8080"))
	if got := r.Count(); got != 2 {
		t.Fatalf("Count = %d, want 2 distinct credential pairs", got)
	}
}

func TestRemovedProxyMarksDoNotChangeAliveCount(t *testing.T) {
	r := NewRotator(RotationSequential, true, 1)
	a := mustProxy(t, "socks5://1.1.1.1:1080")
	b := mustProxy(t, "socks5://2.2.2.2:1080")
	r.AddProxy(a)
	r.AddProxy(b)
	r.ReplaceAll([]*Proxy{mustProxy(t, "socks5://2.2.2.2:1080")})
	if r.Count() != 1 || r.AliveCount() != 1 {
		t.Fatalf("after replace count=%d alive=%d, want 1/1", r.Count(), r.AliveCount())
	}
	r.MarkDead(a) // old in-flight proxy from before reload
	if r.AliveCount() != 1 {
		t.Fatalf("removed proxy MarkDead changed AliveCount to %d, want 1", r.AliveCount())
	}
	r.MarkAlive(a)
	if r.AliveCount() != 1 {
		t.Fatalf("removed proxy MarkAlive changed AliveCount to %d, want 1", r.AliveCount())
	}
}

func TestMarkAliveOnAliveProxyKeepsPoolCache(t *testing.T) {
	r := NewRotator(RotationSequential, true, 1)
	a := mustProxy(t, "socks5://1.1.1.1:1080")
	b := mustProxy(t, "socks5://2.2.2.2:1080")
	r.AddProxy(a)
	r.AddProxy(b)
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	built := !r.poolDirty
	r.mu.Unlock()
	if !built {
		t.Fatal("pool should be built and clean after Next")
	}
	r.MarkAlive(a) // already alive: no transition, no invalidation
	r.mu.Lock()
	dirty := r.poolDirty
	r.mu.Unlock()
	if dirty {
		t.Fatal("MarkAlive on an alive proxy dirtied the pool (O(n) rebuild per request)")
	}
	r.MarkDead(a) // real transition
	r.mu.Lock()
	dirty = r.poolDirty
	r.mu.Unlock()
	if !dirty {
		t.Fatal("MarkDead on an alive proxy should dirty the pool")
	}
	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}
	r.MarkDead(a) // already dead: no transition
	r.mu.Lock()
	dirty = r.poolDirty
	r.mu.Unlock()
	if dirty {
		t.Fatal("MarkDead on an already-dead proxy dirtied the pool")
	}
}
