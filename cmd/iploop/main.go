package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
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
	f, err := os.Open(path) // #nosec
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var lines []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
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
	// VMess base64 and legacy SS carry credentials in the URL "host".
	if scheme == "vmess" || (scheme == "ss" && u.User == nil) {
		return scheme + "://<redacted>"
	}
	// Xray URL schemes require userinfo; without it the host may be a
	// misplaced credential (for example "trojan://password").
	switch scheme {
	case "vless", "trojan", "hysteria2", "hy2", "wireguard", "wg":
		if u.User == nil {
			return scheme + "://<redacted>"
		}
	}
	// Drop control characters to prevent log injection.
	host := u.Host
	for _, c := range host {
		if c < 0x20 || c == 0x7f {
			return "<invalid proxy>"
		}
	}
	return scheme + "://" + host
}

// startXrayManager fills and starts the given manager (the caller stores it
// in its atomic pointer BEFORE calling, so the signal handler can always
// reach it) and returns the local SOCKS5 proxies fronting each instance.
func startXrayManager(ctx context.Context, mgr *xray.Manager, links []string, verbose bool) ([]*proxy.Proxy, error) {
	for _, link := range links {
		if err := ctx.Err(); err != nil {
			mgr.StopAll()
			return nil, err
		}
		ob, err := xray.ParseLink(link)
		if err != nil {
			continue
		}
		if _, err := mgr.AddOutbound(ob); err != nil {
			mgr.StopAll()
			return nil, err
		}
	}
	if err := mgr.StartContext(ctx); err != nil {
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
	mod     time.Time
	size    int64
	set     bool
	lastErr string // last watch error already printed; identical repeats stay silent
	errOut  io.Writer
}

// logOnce prints a watch error only when it differs from the last one, so
// a permanently missing/broken file does not grow the log every 2s.
func (s *fileStamp) logOnce(format string, err error) {
	msg := fmt.Sprintf(format, err)
	if msg == s.lastErr {
		return
	}
	s.lastErr = msg
	out := s.errOut
	if out == nil {
		out = os.Stderr
	}
	fmt.Fprintln(out, msg)
}

func (s *fileStamp) mark(st os.FileInfo) {
	s.mod, s.size, s.set = st.ModTime(), st.Size(), true
}

// poll stats the file once and, if it changed since the last successful
// apply, reads it and calls apply. It reports whether apply succeeded.
// shortcut: a failed apply retries every poll (2s in the watcher); a hanging
// xray download/download-timeout spaces real attempts out by its own timeout.
func (s *fileStamp) poll(path string, apply func(lines []string) bool) bool {
	st, err := os.Stat(path) // #nosec
	if err != nil {
		s.logOnce("proxy file: %v (keeping current proxies)", err)
		return false
	}
	if s.set && st.ModTime().Equal(s.mod) && st.Size() == s.size {
		return false
	}
	time.Sleep(100 * time.Millisecond) // let writers finish
	lines, err := readLines(path)
	if err != nil {
		s.logOnce("proxy file reload: %v (keeping current proxies)", err)
		return false
	}
	if !apply(lines) {
		return false
	}
	s.lastErr = ""
	s.mark(st)
	return true
}

// splitLines sorts proxy-file or -proxies lines into plain proxies and
// xray links, logging and skipping invalid lines. Used identically at
// startup and on every reload so the two paths cannot diverge.
func splitLines(lines []string) (plain []*proxy.Proxy, xrayLinks []string) {
	for _, raw := range lines {
		link, p, err := classify(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Invalid proxy: %s: %v\n", redactProxyForLog(raw), err)
			continue
		}
		if link != "" {
			xrayLinks = append(xrayLinks, link)
		} else if p != nil {
			plain = append(plain, p)
		}
	}
	return plain, xrayLinks
}

// reloader owns the running proxy-set state: the flag-provided proxies and
// xray links, the file-provided xray links, and the local proxies fronting
// the current xray manager. apply swaps that state atomically per reload.
type reloader struct {
	rotator   *proxy.Rotator
	mgr       *atomic.Pointer[xray.Manager]
	flagPlain []*proxy.Proxy
	flagXray  []string
	filePlain []*proxy.Proxy
	fileXray  []string
	locals    []*proxy.Proxy
	verbose   bool
	ctx       context.Context
	mu        sync.Mutex
	lastErr   string
	errOut    io.Writer
}

func (rl *reloader) logOnce(format string, err error) {
	msg := fmt.Sprintf(format, err)
	if msg == rl.lastErr {
		return
	}
	rl.lastErr = msg
	out := rl.errOut
	if out == nil {
		out = os.Stderr
	}
	fmt.Fprintln(out, msg)
}

// localsHealthy reports whether every local xray proxy still fronts a
// running instance. A batch abandoned after repeated crashes (or stopped
// any other way) makes this false, which forces the restart path on the
// next reload even when the xray link set itself is unchanged.
func (rl *reloader) localsHealthy() bool {
	m := rl.mgr.Load()
	if m == nil {
		return len(rl.locals) == 0
	}
	if m.HasLost() {
		return false
	}
	ports := make(map[int]struct{})
	for _, inst := range m.Instances() {
		ports[inst.Port] = struct{}{}
	}
	for _, p := range rl.locals {
		port, err := strconv.Atoi(p.Port)
		if err != nil {
			return false
		}
		if _, ok := ports[port]; !ok {
			return false
		}
	}
	return true
}

// apply applies one version of the proxy file. It returns false when an
// xray restart failed, in which case the previous proxy set (and manager
// pointer) are left untouched; the watcher retries on the next poll.
func (rl *reloader) apply(lines []string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	ctx := rl.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return false
	}
	newPlain, newXray := splitLines(lines)
	if ctx.Err() != nil {
		return false
	}
	if xraySetEqual(newXray, rl.fileXray) && rl.localsHealthy() {
		rl.filePlain = newPlain
		rl.fileXray = newXray
		rl.lastErr = ""
		rl.rotator.ReplaceAll(joinProxies(rl.flagPlain, newPlain, rl.locals))
		fmt.Fprintf(os.Stderr, "proxy file reloaded: %d proxies\n", rl.rotator.Count())
		return true
	}
	old := rl.mgr.Load()
	if ctx.Err() != nil {
		return false
	}
	newMgr := xray.NewManager()
	rl.mgr.Store(newMgr) // reachable by the signal handler even mid-startup
	newLocals, err := startXrayManager(ctx, newMgr, append(append([]string{}, rl.flagXray...), newXray...), rl.verbose)
	if err != nil {
		rl.mgr.CompareAndSwap(newMgr, old)
		newMgr.StopAll()
		if ctx.Err() == nil {
			rl.logOnce("proxy file reload: xray restart failed: %v (keeping current proxies)", err)
		}
		return false
	}
	if ctx.Err() != nil {
		rl.mgr.CompareAndSwap(newMgr, old)
		newMgr.StopAll()
		return false
	}
	rl.lastErr = ""
	rl.filePlain, rl.fileXray, rl.locals = newPlain, newXray, newLocals
	rl.rotator.ReplaceAll(joinProxies(rl.flagPlain, newPlain, rl.locals))
	if rl.verbose {
		for _, inst := range newMgr.Instances() {
			fmt.Fprintf(os.Stderr, "Started xray proxy %q on SOCKS5 127.0.0.1:%d\n", inst.Tag, inst.Port)
		}
	}
	fmt.Fprintf(os.Stderr, "proxy file reloaded: %d proxies\n", rl.rotator.Count())
	if old != nil {
		old.StopAll()
	}
	return true
}

func (rl *reloader) dropLocals(m *xray.Manager, ports []int) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if m == nil || rl.mgr.Load() != m || len(ports) == 0 {
		return
	}
	drop := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		drop[p] = struct{}{}
	}
	kept := rl.locals[:0]
	removed := false
	for _, p := range rl.locals {
		port, err := strconv.Atoi(p.Port)
		if err == nil {
			if _, gone := drop[port]; gone {
				removed = true
				continue
			}
		}
		kept = append(kept, p)
	}
	if !removed {
		return
	}
	rl.locals = kept
	rl.rotator.ReplaceAll(joinProxies(rl.flagPlain, rl.filePlain, rl.locals))
}

func watchXrayLost(ctx context.Context, rl *reloader) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			m := rl.mgr.Load()
			if m == nil {
				continue
			}
			if ports := m.TakeLost(); len(ports) > 0 {
				rl.dropLocals(m, ports)
			}
		}
	}
}

var watchFileInterval = 2 * time.Second

// watchProxyFile polls path and hot-reloads the proxy set on change.
// Plain proxies swap in place; xray restarts only when xray links changed.
// On any failure the current set is kept and the change is retried.
func watchProxyFile(ctx context.Context, path string, rl *reloader, initial os.FileInfo) {
	var stamp fileStamp
	if initial != nil {
		stamp.mark(initial)
	}

	ticker := time.NewTicker(watchFileInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			stamp.poll(path, rl.apply)
		}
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
func watchAllDead(r *proxy.Rotator, skipDead bool, onDead func(), busy ...func() bool) {
	watchAllDeadContext(context.Background(), r, skipDead, onDead, busy...)
}

func watchAllDeadContext(ctx context.Context, r *proxy.Rotator, skipDead bool, onDead func(), busy ...func() bool) {
	ticker := time.NewTicker(watchCheckInterval)
	defer ticker.Stop()
	var deadSince time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			if allProxiesDead(r, skipDead) {
				now := time.Now()
				if deadSince.IsZero() {
					deadSince = now
				}
				if len(busy) > 0 && busy[0] != nil && busy[0]() {
					deadSince = now
					continue
				}
				if now.Sub(deadSince) >= r.ReviveDelay() {
					onDead()
					return
				}
			} else {
				deadSince = time.Time{}
			}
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
	os.Exit(run())
}

// run owns every exit path: cleanup is deferred here (server close, then
// current xray manager stop), so no return path can leak processes. Exit
// codes: 0 help, 2 bad flags, 1 startup failure or all-proxies-dead,
// 130 terminated by signal.
func run() int {
	cfg, err := config.Parse()
	if err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	// The signal goroutine below stops xray concurrently with run()'s
	// return; this defer (registered first, so it runs last) waits for
	// that stop to finish — including temp-dir removal — before exit.
	stopDone := make(chan struct{})
	defer func() {
		cancel()
		<-stopDone
	}()

	var xrayMgr atomic.Pointer[xray.Manager]
	// Stop xray the moment a signal lands, even mid-startup; the deferred
	// stop below covers every non-signal exit.
	go func() {
		defer close(stopDone)
		<-ctx.Done()
		if m := xrayMgr.Load(); m != nil {
			m.StopAll()
		}
	}()
	defer func() {
		if m := xrayMgr.Load(); m != nil {
			m.StopAll()
		}
	}()

	rotator := proxy.NewRotator(cfg.Strategy, cfg.SkipDead, cfg.RequestsPer)

	flagPlain, flagXray := splitLines(cfg.ProxyList)

	var filePlain []*proxy.Proxy
	var fileXray []string
	var initialFileInfo os.FileInfo
	if cfg.ProxyFile != "" {
		initialFileInfo, _ = os.Stat(cfg.ProxyFile) // readLines reports any open error
		lines, err := readLines(cfg.ProxyFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error opening proxy file: %v\n", err)
			return 1
		}
		filePlain, fileXray = splitLines(lines)
	}

	mgr := xray.NewManager()
	xrayMgr.Store(mgr) // before Start, so SIGINT during a long startup still stops xray
	locals, err := startXrayManager(ctx, mgr, append(append([]string{}, flagXray...), fileXray...), cfg.Verbose)
	if ctx.Err() != nil {
		return 130
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error starting xray: %v\n", err)
		return 1
	}
	if cfg.Verbose {
		for _, inst := range mgr.Instances() {
			fmt.Fprintf(os.Stderr, "Started xray proxy %q on SOCKS5 127.0.0.1:%d\n", inst.Tag, inst.Port)
		}
	}
	for _, p := range joinProxies(flagPlain, filePlain, locals) {
		rotator.AddProxy(p)
	}

	if rotator.Count() == 0 {
		fmt.Fprintln(os.Stderr, "No proxies configured. Use -proxies or -proxy-file")
		return 1
	}

	rl := &reloader{
		rotator:   rotator,
		mgr:       &xrayMgr,
		flagPlain: flagPlain,
		flagXray:  flagXray,
		filePlain: filePlain,
		fileXray:  fileXray,
		locals:    locals,
		verbose:   cfg.Verbose,
		ctx:       ctx,
	}

	srv := server.NewServer(rotator, cfg.TrustProxy, cfg.RetryDelay, cfg.DialTimeout, cfg.Verbose, cfg.NoDNS)
	defer func() { _ = srv.Close() }()
	if err := srv.Listen(cfg.ListenAddr); err != nil {
		fmt.Fprintf(os.Stderr, "Error starting server: %v\n", err)
		return 1
	}
	go srv.Serve()

	fmt.Printf("iploop listening on %s with %d proxies (%s rotation)\n",
		srv.Addr(), rotator.Count(), cfg.Strategy)

	var bgWG sync.WaitGroup
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		watchXrayLost(ctx, rl)
	}()
	if cfg.ProxyFile != "" {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			watchProxyFile(ctx, cfg.ProxyFile, rl, initialFileInfo)
		}()
	}

	// All-dead exit runs whether or not the terminal display is enabled;
	// it asks run() to return so the deferred cleanup stops xray too.
	shutdown := make(chan struct{})
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		watchAllDeadContext(ctx, rotator, cfg.SkipDead, func() {
			if cfg.MetricsEnabled {
				fmt.Print("\033[?25h")
			}
			fmt.Fprintf(os.Stderr, "\nAll proxies are dead, exiting\n")
			close(shutdown)
		}, func() bool { return srv.Stats().ActiveConns.Load() > 0 })
	}()

	var display *metrics.Display
	if cfg.MetricsEnabled {
		display = metrics.NewDisplay(rotator, srv.Stats())
		display.StartContext(ctx)
	}

	code := 1
	select {
	case <-ctx.Done():
		code = 130
	case <-shutdown:
		code = 1
	}
	cancel()
	bgWG.Wait()
	if display != nil {
		display.Wait()
	}
	return code
}
