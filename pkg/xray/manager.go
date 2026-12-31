// Package xray manages xray-core processes.
package xray

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Instance struct {
	Port int
	Tag  string
}

type entry struct {
	outbound *XrayOutbound
	port     int
	tag      string
}

type runningBatch struct {
	entries   []*entry
	cmd       *exec.Cmd
	done      chan struct{}
	tmpDir    string
	crashes   int       // consecutive fast crashes inherited from predecessors
	startedAt time.Time // when this process started (for crash-window reset)
}

type Manager struct {
	mu         sync.Mutex
	binPath    string
	entries    []*entry
	batches    []*runningBatch
	startWg    sync.WaitGroup // in-flight launches; StopAll waits for them
	watchWg    sync.WaitGroup // in-flight watchBatch goroutines; StopAll waits for them
	usedPorts  map[int]struct{}
	stopped    atomic.Bool
	stopCtx    context.Context
	stopCancel context.CancelFunc
	lostPorts  []int
	lost       bool
	started    []*entry
	startedSet map[*entry]struct{}
	// Restart tuning, set at construction (before any goroutine starts):
	restartBackoff time.Duration
	crashLimit     int           // fast crashes tolerated before giving up
	crashWindow    time.Duration // a process living this long resets the count
}

// Every outbound HTTP call (version fetch, downloads, checksum fetch) goes
// through this client so a stalled GitHub cannot hang startup forever.
var httpClient = &http.Client{Timeout: 60 * time.Second}

// cappedWriter keeps only the last limit bytes written. xray's combined
// stdout/stderr is pointed here for the life of the process, so an unbounded
// buffer would grow with every warning the process ever logs.
type cappedWriter struct {
	mu    sync.Mutex
	limit int
	buf   []byte
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(p) >= w.limit {
		w.buf = append([]byte(nil), p[len(p)-w.limit:]...)
		return len(p), nil
	}
	w.buf = append(w.buf, p...)
	if len(w.buf) > w.limit {
		w.buf = append([]byte(nil), w.buf[len(w.buf)-w.limit:]...)
	}
	return len(p), nil
}

func (w *cappedWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return string(w.buf)
}

// ponytail: fixed 100 inbounds per xray process; raise if xray handles bigger single configs reliably

func NewManager() *Manager {
	stopCtx, stopCancel := context.WithCancel(context.Background())
	return &Manager{
		usedPorts:      make(map[int]struct{}),
		startedSet:     make(map[*entry]struct{}),
		stopCtx:        stopCtx,
		stopCancel:     stopCancel,
		restartBackoff: 300 * time.Millisecond,
		crashLimit:     5,
		crashWindow:    10 * time.Minute,
	}
}

// xrayCachePath returns ~/.local/bin/xray via the OS user home directory
// (HOME on Unix, %USERPROFILE% on Windows). ok is false when no home
// directory can be determined, so callers never fall back to a
// cwd-relative ".local/bin/xray".
func xrayCachePath() (string, bool) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" || !filepath.IsAbs(home) {
		return "", false
	}
	return filepath.Join(home, ".local", "bin", "xray"), true
}

func executableFile(p string) bool {
	info, err := os.Stat(p)
	if err != nil || info.IsDir() {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return info.Mode().Perm()&0111 != 0
}

// lookupXray finds an installed xray without downloading. Only $PATH hits
// (absolute results only, so a stray ./xray in the working directory can
// never win), fixed system paths, and the ~/.local/bin cache are trusted.
func (m *Manager) lookupXray() (string, bool) {
	if m.binPath != "" {
		return m.binPath, true
	}
	if p, err := exec.LookPath("xray"); err == nil && filepath.IsAbs(p) && executableFile(p) {
		m.binPath = p
		return p, true
	}
	for _, p := range []string{"/usr/local/bin/xray", "/usr/bin/xray"} {
		if executableFile(p) {
			m.binPath = p
			return p, true
		}
	}
	if cachePath, ok := xrayCachePath(); ok && executableFile(cachePath) {
		m.binPath = cachePath
		return cachePath, true
	}
	return "", false
}

func (m *Manager) findXrayBin(ctx context.Context) (string, error) {
	if p, ok := m.lookupXray(); ok {
		return p, nil
	}
	return m.downloadXray(ctx)
}

// Pinned Xray release and per-arch zip SHA256 (from the release .dgst
// files). Bump deliberately: update both together, after checking the new
// release. A checksum fetched from the same origin as the binary proves
// nothing if that origin is compromised, so the expected values live here.
const pinnedXrayVersion = "v26.11.9"

var pinnedXraySHA256 = map[string]string{
	"64":        "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
	"arm64-v8a": "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
	"32":        "225343a01db48e23c1d3091e7fa45971b0d12c20943927846a4a87da374e384d",
	"arm32-v7a": "19c51e08a6562705fb1cb032a84fd87df21d7e27b194f035be7e754dbe3a97b3",
}

func (m *Manager) downloadXray(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if runtime.GOOS != "linux" {
		return "", fmt.Errorf("xray auto-download only supports Linux; install xray manually")
	}
	target, ok := xrayCachePath()
	if !ok {
		return "", fmt.Errorf("cannot determine home directory for xray download")
	}
	binDir := filepath.Dir(target)
	if err := os.MkdirAll(binDir, 0750); err != nil {
		return "", fmt.Errorf("create %s: %w", binDir, err)
	}

	archStr, err := archString()
	if err != nil {
		return "", err
	}
	expectedSHA256, ok := pinnedXraySHA256[archStr]
	if !ok {
		return "", fmt.Errorf("no pinned xray checksum for arch %s", archStr)
	}

	url := fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/download/%s/Xray-linux-%s.zip",
		pinnedXrayVersion, archStr)

	fmt.Fprintf(os.Stderr, "Downloading xray %s (linux-%s)...\n", pinnedXrayVersion, archStr)

	// Download/extract to unique temp files, then rename into place, so two
	// first-runs racing each other cannot corrupt a half-written binary.
	zipFile, err := os.CreateTemp(binDir, "xray-download-*.zip")
	if err != nil {
		return "", fmt.Errorf("create temp file: %w", err)
	}
	tmpZip := zipFile.Name()
	_ = zipFile.Close()
	defer func() { _ = os.Remove(tmpZip) }()

	if err := httpDownloadFileContext(ctx, url, tmpZip); err != nil {
		return "", fmt.Errorf("download xray: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	if err := verifySHA256(tmpZip, expectedSHA256); err != nil {
		return "", fmt.Errorf("verify xray zip: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	binTmp, err := os.CreateTemp(binDir, ".xray-*")
	if err != nil {
		return "", fmt.Errorf("create temp file: %w", err)
	}
	tmpBin := binTmp.Name()
	_ = binTmp.Close()
	defer func() { _ = os.Remove(tmpBin) }()

	if err := unzipXray(tmpZip, tmpBin); err != nil {
		return "", fmt.Errorf("extract xray: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// #nosec
	if err := os.Chmod(tmpBin, 0755); err != nil {
		return "", fmt.Errorf("chmod xray: %w", err)
	}
	if err := os.Rename(tmpBin, target); err != nil {
		return "", fmt.Errorf("install xray: %w", err)
	}

	m.binPath = target
	fmt.Fprintf(os.Stderr, "xray installed to %s\n", target)
	return target, nil
}

// verifySHA256 checks a downloaded file against its pinned expected hash.
func verifySHA256(filePath, expected string) error {
	f, err := os.Open(filePath) // #nosec
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(sum, expected) {
		return fmt.Errorf("sha256 mismatch: got %s, want %s", sum, expected)
	}
	return nil
}

func httpDownloadFile(url, dest string) error {
	return httpDownloadFileContext(context.Background(), url, dest)
}

func httpDownloadFileContext(ctx context.Context, url, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		return fmt.Errorf("http %d", resp.StatusCode)
	}
	f, err := os.Create(dest) // #nosec
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	n, err := io.Copy(f, io.LimitReader(resp.Body, 100*1024*1024+1))
	if err != nil {
		return err
	}
	if n > 100*1024*1024 {
		return fmt.Errorf("download too large")
	}
	return nil
}

func unzipXray(zipPath, dest string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	// Prefer the exact top-level "xray" entry; fall back to any entry whose
	// base name matches (zip entry order is not guaranteed).
	var fallback *zip.File
	for _, f := range r.File {
		if f.Name == "xray" {
			fallback = f
			break
		}
		if fallback == nil && filepath.Base(f.Name) == "xray" {
			fallback = f
		}
	}
	if fallback == nil {
		return fmt.Errorf("xray binary not found in zip")
	}
	rc, err := fallback.Open()
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	out, err := os.Create(dest) // #nosec
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(rc, 50*1024*1024+1))
	closeErr := out.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if n > 50*1024*1024 {
		_ = os.Remove(dest)
		return fmt.Errorf("xray binary too large")
	}
	return nil
}

// archString maps the Go architecture to the suffix used in Xray release
// asset names. shortcut: 32-bit ARM always picks the v7a build; use the old
// uname/cpuinfo probing again if pre-v7 ARM hardware needs installs.
func archString() (string, error) {
	switch runtime.GOARCH {
	case "amd64":
		return "64", nil
	case "386":
		return "32", nil
	case "arm64":
		return "arm64-v8a", nil
	case "arm":
		return "arm32-v7a", nil
	default:
		return "", fmt.Errorf("unsupported arch: %s", runtime.GOARCH)
	}
}

func (m *Manager) AddOutbound(ob *XrayOutbound) (*Instance, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped.Load() {
		return nil, fmt.Errorf("manager stopped")
	}
	if m.usedPorts == nil {
		m.usedPorts = make(map[int]struct{})
	}
	// Port selection and reservation happen under one lock hold, so parallel
	// callers can never be handed the same port.
	port, err := findFreePort(m.usedPorts)
	if err != nil {
		return nil, err
	}
	tag := ob.Tag
	if tag == "" {
		tag = fmt.Sprintf("xray-%d", port)
	}
	m.entries = append(m.entries, &entry{outbound: ob, port: port, tag: tag})
	return &Instance{Port: port, Tag: tag}, nil
}

func (m *Manager) Start() error {
	return m.StartContext(context.Background())
}

func (m *Manager) operationContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	if m.stopCtx == nil {
		return ctx, cancel
	}
	stop := context.AfterFunc(m.stopCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func (m *Manager) baseContext() context.Context {
	if m.stopCtx != nil {
		return m.stopCtx
	}
	return context.Background()
}

func (m *Manager) StartContext(ctx context.Context) (retErr error) {
	launched := false
	defer func() {
		if retErr != nil && launched {
			m.StopAll()
		}
	}()
	if m.stopped.Load() {
		return fmt.Errorf("manager stopped")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := m.operationContext(ctx)
	defer cancel()
	m.mu.Lock()
	if len(m.entries) == 0 {
		m.mu.Unlock()
		return nil
	}
	entries := make([]*entry, len(m.entries))
	copy(entries, m.entries)
	m.mu.Unlock()

	bin, err := m.findXrayBin(ctx)
	if err != nil {
		return err
	}

	const batchSize = 100
	totalBatches := (len(entries) + batchSize - 1) / batchSize
	var firstErr error
	started := 0
	for i := 0; i < len(entries); i += batchSize {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch := entries[i:min(i+batchSize, len(entries))]
		if _, err := m.launchWithRetryMode(ctx, bin, batch, 0, 0, true); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: xray batch %d-%d failed: %v\n", i, i+len(batch), err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		started++
		launched = true
	}
	if started < totalBatches {
		return firstErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

// launchWithRetry is the initial-start policy (baseDelay 0, ports may be
// reassigned between attempts). Crash restarts use launchWithRetryMode with
// reassign false so local SOCKS proxies keep pointing at the same ports.
func (m *Manager) launchWithRetry(bin string, batch []*entry, crashes int, baseDelay time.Duration) (*runningBatch, error) {
	ctx, cancel := m.operationContext(context.Background())
	defer cancel()
	return m.launchWithRetryMode(ctx, bin, batch, crashes, baseDelay, true)
}

func (m *Manager) launchWithRetryMode(ctx context.Context, bin string, batch []*entry, crashes int, baseDelay time.Duration, reassign bool) (*runningBatch, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if m.stopped.Load() {
			return nil, fmt.Errorf("manager stopped")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if baseDelay > 0 {
			// Stay responsive to StopAll instead of blocking in one sleep.
			deadline := time.Now().Add(baseDelay << attempt)
			for time.Now().Before(deadline) {
				if m.stopped.Load() {
					return nil, fmt.Errorf("manager stopped")
				}
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				time.Sleep(10 * time.Millisecond)
			}
			if m.stopped.Load() {
				return nil, fmt.Errorf("manager stopped")
			}
		}
		if attempt > 0 && reassign {
			m.reassignPorts(batch)
		}
		rb, err := m.launchBatchContext(ctx, bin, batch, crashes, reassign)
		if err == nil {
			go m.watchBatch(rb)
			return rb, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func (m *Manager) launchBatch(bin string, batch []*entry, crashes int) (*runningBatch, error) {
	ctx, cancel := m.operationContext(context.Background())
	defer cancel()
	return m.launchBatchContext(ctx, bin, batch, crashes, true)
}

func (m *Manager) launchBatchContext(ctx context.Context, bin string, batch []*entry, crashes int, quarantine bool) (*runningBatch, error) {
	m.mu.Lock()
	if m.stopped.Load() || ctx.Err() != nil {
		m.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("manager stopped")
	}
	m.startWg.Add(1)
	m.mu.Unlock()
	defer m.startWg.Done()
	// One bad link (e.g. fragment mask xray rejects) kills the whole batch
	// config, so quarantine poisons via `xray -test` before the first start.
	// Crash restarts reuse the already-validated entries.
	if quarantine {
		batch = m.quarantineContext(ctx, bin, batch)
	}
	if len(batch) == 0 {
		return nil, fmt.Errorf("all outbounds in batch failed validation")
	}
	tmpDir, err := os.MkdirTemp("", "iploop-xray-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}
	configPath := filepath.Join(tmpDir, "config.json")

	config := buildConfig(batch)

	configJSON, err := json.Marshal(config)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	if err := os.WriteFile(configPath, configJSON, 0600); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("write config: %w", err)
	}

	stderr := &cappedWriter{limit: 4096}
	done := make(chan struct{})
	cmd := exec.Command(bin, "-c", configPath) // #nosec
	cmd.Stdout = stderr                        // ponytail: xray prints fatal errors to stdout, not stderr
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("start xray: %w", err)
	}

	go func() {
		_ = cmd.Wait()
		close(done)
	}()

	ports := make([]int, len(batch))
	for i, e := range batch {
		ports[i] = e.port
	}
	aborted := func() bool { return m.stopped.Load() || ctx.Err() != nil }
	if err := waitForPorts(ports, done, 30*time.Second, aborted); err != nil {
		_ = cmd.Process.Kill()
		<-done
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			err = fmt.Errorf("%v\nxray stderr: %s", err, msg)
		}
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}

	rb := &runningBatch{entries: batch, cmd: cmd, done: done, tmpDir: tmpDir, crashes: crashes, startedAt: time.Now()}
	m.mu.Lock()
	if m.stopped.Load() || ctx.Err() != nil {
		m.mu.Unlock()
		_ = cmd.Process.Kill()
		<-done
		_ = os.RemoveAll(tmpDir)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("manager stopped during startup")
	}
	m.batches = append(m.batches, rb)
	m.watchWg.Add(1)
	if m.startedSet == nil {
		m.startedSet = make(map[*entry]struct{})
	}
	for _, e := range batch {
		if _, ok := m.startedSet[e]; !ok {
			m.startedSet[e] = struct{}{}
			m.started = append(m.started, e)
		}
	}
	m.mu.Unlock()

	return rb, nil
}

// watchBatch restarts a batch whose xray process died on its own. StopAll
// sets stopped first, so deliberate shutdown kills are not restarted.
// A process that keeps dying quickly counts toward crashLimit; past it,
// the batch is abandoned (and logged) instead of looping forever.
func (m *Manager) watchBatch(rb *runningBatch) {
	defer m.watchWg.Done()
	<-rb.done
	if m.stopped.Load() {
		return
	}
	m.mu.Lock()
	m.batches = filterBatches(m.batches, rb)
	m.mu.Unlock()
	_ = os.RemoveAll(rb.tmpDir)

	crashes := rb.crashes
	if time.Since(rb.startedAt) < m.crashWindow {
		crashes++
	} else {
		crashes = 0
	}
	if crashes > m.crashLimit {
		fmt.Fprintf(os.Stderr, "xray batch (%d proxies) crashed %d times within %s, giving up\n", len(rb.entries), crashes, m.crashWindow)
		m.recordLost(rb.entries)
		return
	}
	if _, err := m.launchWithRetryMode(m.baseContext(), m.binPath, rb.entries, crashes, m.restartBackoff, false); err != nil {
		if !m.stopped.Load() {
			fmt.Fprintf(os.Stderr, "Warning: xray batch (%d proxies) did not restart\n", len(rb.entries))
			m.recordLost(rb.entries)
		}
	}
}

func (m *Manager) recordLost(entries []*entry) {
	ports := make([]int, 0, len(entries))
	for _, e := range entries {
		ports = append(ports, e.port)
	}
	m.mu.Lock()
	m.lost = true
	m.lostPorts = append(m.lostPorts, ports...)
	for _, e := range entries {
		delete(m.startedSet, e)
	}
	kept := m.started[:0]
	for _, e := range m.started {
		if _, ok := m.startedSet[e]; ok {
			kept = append(kept, e)
		}
	}
	m.started = kept
	m.mu.Unlock()
}

// HasLost reports whether any batch was abandoned on this manager.
func (m *Manager) HasLost() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lost
}

// TakeLost returns and clears local ports whose Xray batch was given up.
func (m *Manager) TakeLost() []int {
	m.mu.Lock()
	ports := m.lostPorts
	m.lostPorts = nil
	m.mu.Unlock()
	return ports
}

func filterBatches(in []*runningBatch, drop *runningBatch) []*runningBatch {
	out := in[:0]
	for _, b := range in {
		if b != drop {
			out = append(out, b)
		}
	}
	return out
}

// Instances returns every started instance, including batches currently in
// their restart window, but excluding batches that were abandoned.
func (m *Manager) Instances() []*Instance {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.started) == 0 {
		return nil
	}
	out := make([]*Instance, 0, len(m.started))
	for _, e := range m.started {
		out = append(out, &Instance{Port: e.port, Tag: e.tag})
	}
	return out
}

func (m *Manager) StopAll() {
	m.stopped.Store(true)
	if m.stopCancel != nil {
		m.stopCancel()
	}
	m.mu.Lock()
	batches := m.batches
	m.batches = nil
	m.started = nil
	m.startedSet = nil
	m.mu.Unlock()

	for _, b := range batches {
		if b.cmd != nil && b.cmd.Process != nil {
			_ = b.cmd.Process.Kill()
		}
	}
	for _, b := range batches {
		if b.done != nil {
			<-b.done
		}
	}
	m.startWg.Wait()
	m.watchWg.Wait()
	for _, b := range batches {
		_ = os.RemoveAll(b.tmpDir)
	}
}

func buildConfig(entries []*entry) map[string]any {
	inbounds := make([]any, 0, len(entries))
	outbounds := make([]any, 0, len(entries)+1)
	rules := make([]any, 0, len(entries))

	for _, e := range entries {
		tag := fmt.Sprintf("%s-%d", slugTag(e.tag), e.port)
		inbounds = append(inbounds, map[string]any{
			"tag":      fmt.Sprintf("socks5-%s", tag),
			"port":     e.port,
			"listen":   "127.0.0.1",
			"protocol": "socks",
			"settings": map[string]any{
				"udp":  true,
				"auth": "noauth",
			},
			"sniffing": map[string]any{
				"enabled":      true,
				"destOverride": []string{"http", "tls"},
			},
		})

		outbounds = append(outbounds, configToRaw(e.outbound, tag))

		rules = append(rules, map[string]any{
			"type":        "field",
			"inboundTag":  []string{fmt.Sprintf("socks5-%s", tag)},
			"outboundTag": tag,
		})
	}

	outbounds = append(outbounds, map[string]any{
		"protocol": "dns",
		"tag":      "dns-outbound",
	})

	return map[string]any{
		"log": map[string]any{
			"loglevel": "warning", // ponytail: stderr captured, shown only if the batch fails to start
		},
		"dns": map[string]any{
			"servers": []any{
				"https+local://1.1.1.1/dns-query",
				"https+local://1.0.0.1/dns-query",
				"localhost",
			},
			"queryStrategy": "UseIP",
			"disableCache":  false,
			"tag":           "dns-outbound",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "IPOnDemand",
			"rules":          rules,
		},
	}
}

func configToRaw(ob *XrayOutbound, tag string) map[string]any {
	raw := map[string]any{
		"protocol": ob.Protocol,
		"tag":      tag,
		"settings": ob.Settings,
	}
	if ob.StreamSettings != nil {
		raw["streamSettings"] = ob.StreamSettings
	}
	return raw
}

// ponytail: ports picked below the ephemeral range (usually 32768-60999),
// so outbound probe connections can never squat on a future xray listen port (EADDRINUSE -> xray exits)
func findFreePort(used map[int]struct{}) (int, error) {
	for i := 0; i < 50; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(20000))
		if err != nil {
			return 0, err
		}
		port := 10000 + int(n.Int64())
		if _, ok := used[port]; ok {
			continue
		}
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err == nil {
			_ = ln.Close()
			used[port] = struct{}{}
			return port, nil
		}
	}
	// Fallback: ephemeral port, but still marked used so it cannot be
	// handed out twice before xray binds it.
	for attempts := 0; attempts < 1000; attempts++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		if _, taken := used[port]; !taken {
			used[port] = struct{}{}
			return port, nil
		}
	}
	return 0, fmt.Errorf("no free port available")
}

// quarantine drops entries xray refuses to load. The whole batch is tested
// first; only if it fails is each entry tested alone (bounded parallelism,
// worst case n small tests instead of a bisection tree of 100-node configs).
func (m *Manager) quarantine(bin string, batch []*entry) []*entry {
	ctx, cancel := m.operationContext(context.Background())
	defer cancel()
	return m.quarantineContext(ctx, bin, batch)
}

func (m *Manager) quarantineContext(ctx context.Context, bin string, batch []*entry) []*entry {
	if err := testConfigContext(ctx, bin, batch); err == nil {
		return batch
	}
	ok := make([]bool, len(batch))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, e := range batch {
		wg.Add(1)
		go func(i int, e *entry) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			if err := testConfigContext(ctx, bin, []*entry{e}); err == nil {
				ok[i] = true
			} else if ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "Warning: dropping invalid xray config (tag %q)\n", e.tag)
			}
		}(i, e)
	}
	wg.Wait()
	out := make([]*entry, 0, len(batch))
	for i, e := range batch {
		if ok[i] {
			out = append(out, e)
		}
	}
	return out
}

var xrayTestTimeout = 10 * time.Second

func testConfigContext(ctx context.Context, bin string, batch []*entry) error {
	ctx, cancel := context.WithTimeout(ctx, xrayTestTimeout)
	defer cancel()
	dir, err := os.MkdirTemp("", "iploop-xray-test-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "config.json")
	b, err := json.Marshal(buildConfig(batch))
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		return err
	}
	if out, err := exec.CommandContext(ctx, bin, "-test", "-c", path).CombinedOutput(); err != nil { // #nosec
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) reassignPorts(batch []*entry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.usedPorts == nil {
		m.usedPorts = make(map[int]struct{})
		for _, e := range m.entries {
			m.usedPorts[e.port] = struct{}{}
		}
	}
	for _, e := range batch {
		delete(m.usedPorts, e.port)
		if p, err := findFreePort(m.usedPorts); err == nil {
			e.port = p
		} else {
			m.usedPorts[e.port] = struct{}{} // keep it reserved; port unchanged
		}
	}
}

const xrayStartupGrace = 100 * time.Millisecond

func waitForPorts(ports []int, done <-chan struct{}, timeout time.Duration, aborted func() bool) error {
	deadline := time.Now().Add(timeout)
	remaining := make(map[int]struct{})
	for _, p := range ports {
		remaining[p] = struct{}{}
	}
	var mu sync.Mutex
	sem := make(chan struct{}, 50) // ponytail: cap concurrent dials; unbounded x N ports = thundering herd
	for len(remaining) > 0 {
		select {
		case <-done:
			return fmt.Errorf("xray process exited unexpectedly")
		default:
		}
		if aborted != nil && aborted() {
			return fmt.Errorf("manager stopped")
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout waiting for %d xray ports", len(remaining))
		}

		mu.Lock()
		check := make([]int, 0, len(remaining))
		for p := range remaining {
			check = append(check, p)
		}
		mu.Unlock()

		var wg sync.WaitGroup
		for _, port := range check {
			wg.Add(1)
			sem <- struct{}{}
			go func(port int) {
				defer wg.Done()
				defer func() { <-sem }()
				conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 100*time.Millisecond)
				if err == nil {
					_ = conn.Close()
					mu.Lock()
					delete(remaining, port)
					mu.Unlock()
				}
			}(port)
		}
		wg.Wait()
		mu.Lock()
		n := len(remaining)
		mu.Unlock()
		if n > 0 {
			time.Sleep(50 * time.Millisecond)
		}
	}
	// A foreign listener on one of the chosen ports can answer the probe even
	// when xray failed to bind and exited. Stay alive briefly after all ports
	// answer, then confirm the child is still running.
	select {
	case <-done:
		return fmt.Errorf("xray process exited unexpectedly")
	case <-time.After(xrayStartupGrace):
	}
	if aborted != nil && aborted() {
		return fmt.Errorf("manager stopped")
	}
	select {
	case <-done:
		return fmt.Errorf("xray process exited unexpectedly")
	default:
		return nil
	}
}

func slugTag(tag string) string {
	if tag == "" {
		return "xray"
	}
	s := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, tag)
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	s = strings.Trim(s, "-")
	if s == "" {
		return "xray"
	}
	return s
}
