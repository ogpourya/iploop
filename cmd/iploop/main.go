package main

import (
	"bufio"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ogpourya/iploop/pkg/config"
	"github.com/ogpourya/iploop/pkg/metrics"
	"github.com/ogpourya/iploop/pkg/proxy"
	"github.com/ogpourya/iploop/pkg/server"
	"github.com/ogpourya/iploop/pkg/xray"
)

func isXrayLink(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(s, "vless://") ||
		strings.HasPrefix(s, "vmess://") ||
		strings.HasPrefix(s, "trojan://") ||
		strings.HasPrefix(s, "ss://") ||
		strings.HasPrefix(s, "hysteria2://") ||
		strings.HasPrefix(s, "hy2://") ||
		strings.HasPrefix(s, "wireguard://") ||
		strings.HasPrefix(s, "wg://")
}

// classify sorts one -proxies/proxy-file line into an xray link or a plain proxy.
// Blank lines and comments return ("", nil, nil).
func classify(raw string) (string, *proxy.Proxy, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw[0] == '#' {
		return "", nil, nil
	}
	if isXrayLink(raw) {
		if _, err := xray.ParseLink(raw); err != nil {
			return "", nil, fmt.Errorf("parsing xray link: %w", err)
		}
		return raw, nil, nil
	}
	p, err := proxy.NewProxy(raw)
	if err != nil {
		return "", nil, err
	}
	return "", p, nil
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines, scanner.Err()
}

// redactProxyForLog renders a proxy line safe to print: scheme and host
// only, never credentials, and never echoes unparsable input back.
func redactProxyForLog(s string) string {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" {
		return "<invalid proxy>"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "?"
	}
	return scheme + "://" + u.Host
}

// startXrayManager fills and starts the given manager (the caller stores it
// in its atomic pointer BEFORE calling, so the signal handler can always
// reach it) and returns the local SOCKS5 proxies fronting each instance.
func startXrayManager(mgr *xray.Manager, links []string, verbose bool) ([]*proxy.Proxy, error) {
	mgr.Verbose = verbose
	for _, link := range links {
		ob, err := xray.ParseLink(link)
		if err != nil {
			continue
		}
		if _, err := mgr.AddOutbound(ob); err != nil {
			continue
		}
	}
	if err := mgr.Start(); err != nil {
		mgr.StopAll()
		return nil, err
	}
	var locals []*proxy.Proxy
	for _, inst := range mgr.Instances() {
		p, err := proxy.NewProxy(fmt.Sprintf("socks5://127.0.0.1:%d", inst.Port))
		if err != nil {
			continue
		}
		locals = append(locals, p)
	}
	return locals, nil
}

func xraySetEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	n := make(map[string]int, len(a))
	for _, s := range a {
		n[s]++
	}
	for _, s := range b {
		n[s]--
		if n[s] < 0 {
			return false
		}
	}
	return true
}

// fileStamp tracks the proxy file identity last successfully applied.
// A stamp is recorded only after apply succeeds, so a failed reload is
// retried on the next poll instead of being silently consumed.
type fileStamp struct {
	mod  time.Time
	size int64
	set  bool
}

func (s *fileStamp) mark(st os.FileInfo) {
	s.mod, s.size, s.set = st.ModTime(), st.Size(), true
}

// poll stats the file once and, if it changed since the last successful
// apply, reads it and calls apply. It reports whether apply succeeded.
// shortcut: a failed apply retries every poll (2s in the watcher); a hanging
// xray download/download-timeout spaces real attempts out by its own timeout.
func (s *fileStamp) poll(path string, apply func(lines []string) bool) bool {
	st, err := os.Stat(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxy file: %v (keeping current proxies)\n", err)
		return false
	}
	if s.set && st.ModTime().Equal(s.mod) && st.Size() == s.size {
		return false
	}
	time.Sleep(100 * time.Millisecond) // let writers finish
	lines, err := readLines(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "proxy file reload: %v (keeping current proxies)\n", err)
		return false
	}
	if !apply(lines) {
		return false
	}
	s.mark(st)
	return true
}

// applyProxyLines applies one version of the proxy file to the rotator.
// It returns false when an xray restart failed, in which case the previous
// proxy set (and manager pointer) are left untouched. fileXray and locals
// are the caller's running state, updated in place on success.
func applyProxyLines(lines []string, rotator *proxy.Rotator, mgr *atomic.Pointer[xray.Manager], flagPlain []*proxy.Proxy, flagXray []string, fileXray *[]string, locals *[]*proxy.Proxy, verbose bool) bool {
	var newPlain []*proxy.Proxy
	var newXray []string
	for _, raw := range lines {
		link, p, err := classify(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid proxy: %s: %v\n", redactProxyForLog(raw), err)
			continue
		}
		if link != "" {
			newXray = append(newXray, link)
		} else if p != nil {
			newPlain = append(newPlain, p)
		}
	}
	if xraySetEqual(newXray, *fileXray) {
		*fileXray = newXray
		rotator.ReplaceAll(joinProxies(flagPlain, newPlain, *locals))
		fmt.Fprintf(os.Stderr, "proxy file reloaded: %d proxies\n", rotator.Count())
		return true
	}
	old := mgr.Load()
	newMgr := xray.NewManager()
	mgr.Store(newMgr) // reachable by the signal handler even mid-startup
	newLocals, err := startXrayManager(newMgr, append(append([]string{}, flagXray...), newXray...), verbose)
	if err != nil {
		mgr.CompareAndSwap(newMgr, old)
		newMgr.StopAll()
		fmt.Fprintf(os.Stderr, "proxy file reload: xray restart failed: %v (keeping current proxies)\n", err)
		return false
	}
	*fileXray, *locals = newXray, newLocals
	rotator.ReplaceAll(joinProxies(flagPlain, newPlain, *locals))
	if verbose {
		for _, inst := range newMgr.Instances() {
			fmt.Fprintf(os.Stderr, "Started xray proxy '%s' on SOCKS5 127.0.0.1:%d\n", inst.Tag, inst.Port)
		}
	}
	fmt.Fprintf(os.Stderr, "proxy file reloaded: %d proxies\n", rotator.Count())
	if old != nil {
		old.StopAll()
	}
	return true
}

// watchProxyFile polls path and hot-reloads the proxy set on change.
// Plain proxies swap in place; xray restarts only when xray links changed.
// On any failure the current set is kept and the change is retried.
func watchProxyFile(path string, rotator *proxy.Rotator, mgr *atomic.Pointer[xray.Manager], flagPlain []*proxy.Proxy, flagXray, fileXray []string, locals []*proxy.Proxy, verbose bool) {
	var stamp fileStamp
	if st, err := os.Stat(path); err == nil {
		stamp.mark(st)
	}

	apply := func(lines []string) bool {
		return applyProxyLines(lines, rotator, mgr, flagPlain, flagXray, &fileXray, &locals, verbose)
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		stamp.poll(path, apply)
	}
}

var watchCheckInterval = 500 * time.Millisecond

func allProxiesDead(r *proxy.Rotator, skipDead bool) bool {
	return skipDead && r.Count() > 0 && r.AliveCount() == 0
}

// watchAllDead polls liveness independently of the metrics display and
// calls onDead once every proxy has been dead continuously for at least
// the rotator's revive delay. The sustained window matters: revival makes
// a dead proxy retryable after that delay, and successful dials mark it
// alive again, so a brief total outage must not exit the process before
// that retry ever happens. (Tying this to the display meant -metrics=false
// silently disabled the exit.)
func watchAllDead(r *proxy.Rotator, skipDead bool, onDead func()) {
	ticker := time.NewTicker(watchCheckInterval)
	defer ticker.Stop()
	var deadSince time.Time
	for range ticker.C {
		if allProxiesDead(r, skipDead) {
			if deadSince.IsZero() {
				deadSince = time.Now()
			}
			if time.Since(deadSince) >= r.ReviveDelay() {
				onDead()
				return
			}
		} else {
			deadSince = time.Time{}
		}
	}
}

func joinProxies(groups ...[]*proxy.Proxy) []*proxy.Proxy {
	var out []*proxy.Proxy
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

func main() {
	cfg, err := config.Parse()
	if err != nil {
		if err == flag.ErrHelp {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	var xrayMgr atomic.Pointer[xray.Manager]
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		if cfg.MetricsEnabled {
			fmt.Print("\033[?25h\n")
		}
		if m := xrayMgr.Load(); m != nil {
			m.StopAll()
		}
		os.Exit(130)
	}()

	rotator := proxy.NewRotator(cfg.Strategy, cfg.SkipDead, cfg.RequestsPer)

	var flagPlain []*proxy.Proxy
	var flagXray []string
	for _, raw := range cfg.ProxyList {
		link, p, err := classify(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid proxy: %s: %v\n", redactProxyForLog(raw), err)
			continue
		}
		if link != "" {
			flagXray = append(flagXray, link)
		} else if p != nil {
			flagPlain = append(flagPlain, p)
		}
	}

	var filePlain []*proxy.Proxy
	var fileXray []string
	if cfg.ProxyFile != "" {
		lines, err := readLines(cfg.ProxyFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error opening proxy file: %v\n", err)
			os.Exit(1)
		}
		for _, raw := range lines {
			link, p, err := classify(raw)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Invalid proxy: %s: %v\n", redactProxyForLog(raw), err)
				continue
			}
			if link != "" {
				fileXray = append(fileXray, link)
			} else if p != nil {
				filePlain = append(filePlain, p)
			}
		}
	}

	mgr := xray.NewManager()
	xrayMgr.Store(mgr) // before Start, so SIGINT during a long startup still stops xray
	locals, err := startXrayManager(mgr, append(append([]string{}, flagXray...), fileXray...), cfg.Verbose)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error starting xray: %v\n", err)
		os.Exit(1)
	}
	if cfg.Verbose {
		for _, inst := range mgr.Instances() {
			fmt.Fprintf(os.Stderr, "Started xray proxy '%s' on SOCKS5 127.0.0.1:%d\n", inst.Tag, inst.Port)
		}
	}
	for _, p := range joinProxies(flagPlain, filePlain, locals) {
		rotator.AddProxy(p)
	}

	if rotator.Count() == 0 {
		fmt.Fprintln(os.Stderr, "No proxies configured. Use -proxies or -proxy-file")
		mgr.StopAll()
		os.Exit(1)
	}

	srv := server.NewServer(rotator, cfg.TrustProxy, cfg.RetryDelay, cfg.DialTimeout, cfg.Verbose, cfg.NoDNS)
	if err := srv.Listen(cfg.ListenAddr); err != nil {
		fmt.Fprintf(os.Stderr, "Error starting server: %v\n", err)
		mgr.StopAll() // do not orphan xray processes on the way out
		os.Exit(1)
	}
	go srv.Serve()

	fmt.Printf("iploop listening on %s with %d proxies (%s rotation)\n",
		srv.Addr(), rotator.Count(), cfg.Strategy)

	if cfg.ProxyFile != "" {
		go watchProxyFile(cfg.ProxyFile, rotator, &xrayMgr, flagPlain, flagXray, fileXray, locals, cfg.Verbose)
	}

	// All-dead exit runs whether or not the terminal display is enabled.
	go watchAllDead(rotator, cfg.SkipDead, func() {
		if cfg.MetricsEnabled {
			fmt.Print("\033[?25h")
		}
		fmt.Fprintf(os.Stderr, "\nAll proxies are dead, exiting\n")
		srv.Close()
		os.Exit(1)
	})

	if cfg.MetricsEnabled {
		display := metrics.NewDisplay(rotator, srv.Stats())
		display.Start()
	}

	select {}
}
