// Package config parses iploop command-line flags.
package config

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/ogpourya/iploop/pkg/proxy"
)

type Config struct {
	ListenAddr     string
	ProxyFile      string
	ProxyList      []string
	Strategy       proxy.RotationStrategy
	SkipDead       bool
	RequestsPer    int // -1 means 'auto' (stay until the proxy dies)
	TrustProxy     bool
	RetryDelay     int // Milliseconds to wait between retries
	DialTimeout    int // Seconds for proxy dial timeout
	MetricsEnabled bool
	Verbose        bool
	NoDNS          bool
}

func Parse() (*Config, error) {
	fs := flag.NewFlagSet(os.Args[0], flag.ContinueOnError)
	return parse(fs, os.Args[1:])
}

func parse(fs *flag.FlagSet, args []string) (*Config, error) {
	cfg := &Config{}

	fs.StringVar(&cfg.ListenAddr, "listen", "127.0.0.1:33333", "Listen address")
	fs.StringVar(&cfg.ProxyFile, "proxy-file", "", "Path to proxy list file")
	var proxyList string
	fs.StringVar(&proxyList, "proxies", "", "Comma-separated proxy list (links containing commas must go in -proxy-file)")
	var strategy string
	fs.StringVar(&strategy, "strategy", "sequential", "Rotation strategy: random or sequential")
	fs.BoolVar(&cfg.SkipDead, "skip-dead", false, "Skip dead proxies (default: keep using them)")
	var requestsPer string
	fs.StringVar(&requestsPer, "requests-per-proxy", "1", "Number of requests per proxy before rotation (default: 1, 'auto' to stay on same proxy as long as it is alive)")
	fs.BoolVar(&cfg.TrustProxy, "trust-proxy", false, "Trust HTTPS proxy certificates (skip TLS verification)")
	fs.IntVar(&cfg.RetryDelay, "retry-delay", 100, "Delay in milliseconds between retries")
	fs.IntVar(&cfg.DialTimeout, "dial-timeout", 5, "Timeout in seconds for proxy connections")
	fs.BoolVar(&cfg.MetricsEnabled, "metrics", true, "Enable terminal metrics")
	fs.BoolVar(&cfg.Verbose, "v", false, "Verbose logging")
	fs.BoolVar(&cfg.NoDNS, "no-dns", true, "Skip local DNS resolution; pass hostnames as-is to upstream proxies")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}

	if proxyList != "" {
		cfg.ProxyList = strings.Split(proxyList, ",")
	}

	switch strategy {
	case "sequential", "seq":
		cfg.Strategy = proxy.RotationSequential
	case "random":
		cfg.Strategy = proxy.RotationRandom
	default:
		return nil, fmt.Errorf("unknown -strategy %q (want sequential or random)", strategy)
	}

	if requestsPer == "auto" {
		cfg.RequestsPer = -1
	} else {
		n, err := strconv.Atoi(requestsPer)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("invalid -requests-per-proxy %q (want a positive number or 'auto')", requestsPer)
		}
		cfg.RequestsPer = n
	}

	if cfg.ListenAddr == "" {
		return nil, fmt.Errorf("invalid -listen %q (want host:port)", cfg.ListenAddr)
	}
	if _, port, err := net.SplitHostPort(cfg.ListenAddr); err != nil {
		return nil, fmt.Errorf("invalid -listen %q (want host:port): %v", cfg.ListenAddr, err)
	} else if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return nil, fmt.Errorf("invalid -listen %q (want a port in 0-65535)", cfg.ListenAddr)
	}
	if cfg.DialTimeout < 1 {
		return nil, fmt.Errorf("invalid -dial-timeout %d (want >= 1 second)", cfg.DialTimeout)
	}
	if cfg.RetryDelay < 0 {
		return nil, fmt.Errorf("invalid -retry-delay %d (want >= 0 milliseconds)", cfg.RetryDelay)
	}

	if cfg.ProxyFile == "" {
		cfg.ProxyFile = os.Getenv("IPLOOP_PROXY_FILE")
	}

	return cfg, nil
}
