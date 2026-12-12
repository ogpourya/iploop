package proxy

import (
	"testing"
	"time"
)

func TestNewProxyDefaults(t *testing.T) {
	cases := []struct {
		url  string
		typ  ProxyType
		port string
	}{
		{"http://h1", ProxyTypeHTTP, "80"},
		{"https://h2", ProxyTypeHTTPS, "443"},
		{"socks4://h3", ProxyTypeSOCKS4, "1080"},
		{"socks5://h4", ProxyTypeSOCKS5, "1080"},
		{"socks5://h5:9999", ProxyTypeSOCKS5, "9999"},
		{"HTTP://h6:8080", ProxyTypeHTTP, "8080"},
	}
	for _, c := range cases {
		p := mustProxy(t, c.url)
		if p.Type != c.typ || p.Port != c.port {
			t.Fatalf("%s: got type=%v port=%q, want %v/%q", c.url, p.Type, p.Port, c.typ, c.port)
		}
		if !p.IsAlive() {
			t.Fatalf("%s: new proxy should start alive", c.url)
		}
	}
}

func TestNewProxyAuthAndErrors(t *testing.T) {
	p := mustProxy(t, "http://user:pass@127.0.0.1:8080")
	if p.Username != "user" || p.Password != "pass" {
		t.Fatalf("creds = %q/%q", p.Username, p.Password)
	}
	if p.ProxyAuth != "Basic dXNlcjpwYXNz" {
		t.Fatalf("ProxyAuth = %q", p.ProxyAuth)
	}
	if q := mustProxy(t, "socks5://127.0.0.1:1080"); q.ProxyAuth != "" || q.Username != "" {
		t.Fatalf("credless proxy got auth %q user %q", q.ProxyAuth, q.Username)
	}
	for _, bad := range []string{"", "ftp://h:21", "http://", "://x", "noscheme"} {
		if _, err := NewProxy(bad); err == nil {
			t.Fatalf("NewProxy(%q): want error", bad)
		}
	}
}

func TestNewProxyIPv6(t *testing.T) {
	p := mustProxy(t, "socks5://[::1]:1080")
	if p.Address() != "[::1]:1080" {
		t.Fatalf("Address = %q, want [::1]:1080", p.Address())
	}
	if p.String() != "socks5://[::1]:1080" {
		t.Fatalf("String = %q", p.String())
	}
}

func TestProxyStringHidesPassword(t *testing.T) {
	p := mustProxy(t, "http://user:s3cret@127.0.0.1:8080")
	if got := p.String(); contains(got, "s3cret") || contains(got, "user") {
		t.Fatalf("String leaks credentials: %q", got)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestProxyCountersAndAlive(t *testing.T) {
	p := mustProxy(t, "socks5://127.0.0.1:1080")
	p.RecordRequest(10 * time.Millisecond)
	p.RecordRequest(30 * time.Millisecond)
	p.RecordFailure()
	if p.requests.Load() != 2 || p.failures.Load() != 1 || p.totalTime.Load() != int64(40*time.Millisecond) {
		t.Fatalf("counters req=%d fail=%d total=%d", p.requests.Load(), p.failures.Load(), p.totalTime.Load())
	}
	p.MarkDead()
	if p.IsAlive() || p.deadAt.Load() == 0 {
		t.Fatal("MarkDead should clear alive and stamp deadAt")
	}
	p.MarkAlive()
	if !p.IsAlive() || p.deadAt.Load() != 0 {
		t.Fatal("MarkAlive should restore alive and clear deadAt")
	}
}
