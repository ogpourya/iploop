package config

import (
	"flag"
	"io"
	"testing"

	"github.com/ogpourya/iploop/pkg/proxy"
)

func parseArgs(t *testing.T, args ...string) *Config {
	t.Helper()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cfg, err := parse(fs, args)
	if err != nil {
		t.Fatalf("parse(%v): %v", args, err)
	}
	return cfg
}

func parseErr(t *testing.T, args ...string) error {
	t.Helper()
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	_, err := parse(fs, args)
	return err
}

func TestDefaults(t *testing.T) {
	cfg := parseArgs(t)
	if cfg.ListenAddr != "127.0.0.1:33333" {
		t.Fatalf("ListenAddr = %q, want loopback default", cfg.ListenAddr)
	}
	if cfg.TrustProxy {
		t.Fatal("TrustProxy default = true, want false (README contract)")
	}
	if cfg.Strategy != proxy.RotationSequential {
		t.Fatalf("Strategy = %v, want sequential", cfg.Strategy)
	}
	if cfg.RequestsPer != 1 {
		t.Fatalf("RequestsPer = %d, want 1", cfg.RequestsPer)
	}
	if cfg.RetryDelay != 100 || cfg.DialTimeout != 5 {
		t.Fatalf("RetryDelay/DialTimeout = %d/%d, want 100/5", cfg.RetryDelay, cfg.DialTimeout)
	}
	if !cfg.MetricsEnabled || !cfg.NoDNS || cfg.SkipDead || cfg.Verbose {
		t.Fatalf("bool defaults wrong: %+v", cfg)
	}
}

func TestProxyListSplit(t *testing.T) {
	cfg := parseArgs(t, "-proxies", "http://a:80,socks5://b:1080")
	if len(cfg.ProxyList) != 2 || cfg.ProxyList[0] != "http://a:80" {
		t.Fatalf("ProxyList = %v", cfg.ProxyList)
	}
}

func TestStrategyParsing(t *testing.T) {
	if got := parseArgs(t, "-strategy", "random").Strategy; got != proxy.RotationRandom {
		t.Fatalf("random: got %v", got)
	}
	if got := parseArgs(t, "-strategy", "seq").Strategy; got != proxy.RotationSequential {
		t.Fatalf("seq: got %v", got)
	}
	if err := parseErr(t, "-strategy", "bogus"); err == nil {
		t.Fatal("bogus strategy: want error, got nil (must not silently pick random)")
	}
}

func TestRequestsPerParsing(t *testing.T) {
	if got := parseArgs(t, "-requests-per-proxy", "auto").RequestsPer; got != -1 {
		t.Fatalf("auto: got %d, want -1", got)
	}
	if got := parseArgs(t, "-requests-per-proxy", "5").RequestsPer; got != 5 {
		t.Fatalf("5: got %d", got)
	}
	for _, bad := range []string{"0", "-3", "abc", "2junk"} {
		if err := parseErr(t, "-requests-per-proxy", bad); err == nil {
			t.Fatalf("-requests-per-proxy %q: want error", bad)
		}
	}
}

func TestNumericValidation(t *testing.T) {
	if err := parseErr(t, "-dial-timeout", "0"); err == nil {
		t.Fatal("dial-timeout 0: want error (0 deadline breaks every handshake)")
	}
	if err := parseErr(t, "-dial-timeout", "-1"); err == nil {
		t.Fatal("dial-timeout -1: want error")
	}
	if err := parseErr(t, "-retry-delay", "-5"); err == nil {
		t.Fatal("retry-delay -5: want error")
	}
	cfg := parseArgs(t, "-trust-proxy=true", "-dial-timeout", "9")
	if !cfg.TrustProxy || cfg.DialTimeout != 9 {
		t.Fatalf("explicit flags not applied: %+v", cfg)
	}
}

func TestListenValidation(t *testing.T) {
	for _, bad := range []string{"", "127.0.0.1", "127.0.0.1:abc", "127.0.0.1:70000", "127.0.0.1:-1"} {
		if err := parseErr(t, "-listen", bad); err == nil {
			t.Fatalf("-listen %q: want error", bad)
		}
	}
	for _, good := range []string{"127.0.0.1:33333", ":33333", "[::1]:8080"} {
		if cfg := parseArgs(t, "-listen", good); cfg.ListenAddr != good {
			t.Fatalf("-listen %q: got %q", good, cfg.ListenAddr)
		}
	}
}

func TestProxyFileEnvFallback(t *testing.T) {
	t.Setenv("IPLOOP_PROXY_FILE", "/tmp/from-env.txt")
	if got := parseArgs(t).ProxyFile; got != "/tmp/from-env.txt" {
		t.Fatalf("env fallback: got %q", got)
	}
	if got := parseArgs(t, "-proxy-file", "/tmp/from-flag.txt").ProxyFile; got != "/tmp/from-flag.txt" {
		t.Fatalf("flag should win over env: got %q", got)
	}
}
