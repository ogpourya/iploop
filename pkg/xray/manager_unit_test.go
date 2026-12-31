package xray

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSlugTag(t *testing.T) {
	cases := map[string]string{
		"":         "xray",
		"hello":    "hello",
		"my node!": "my-node",
		"--a--b--": "a-b",
		"!!!":      "xray",
		"a__b  c":  "a-b-c",
	}
	for in, want := range cases {
		if got := slugTag(in); got != want {
			t.Fatalf("slugTag(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCappedWriterKeepsTail(t *testing.T) {
	w := &cappedWriter{limit: 4096}
	data := bytes.Repeat([]byte("a"), 3000)
	data = append(data, bytes.Repeat([]byte("b"), 3000)...)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	s := w.String()
	if len(s) != 4096 {
		t.Fatalf("len = %d, want capped 4096", len(s))
	}
	if !strings.HasSuffix(s, strings.Repeat("b", 100)) {
		t.Fatal("tail not preserved")
	}
	// Concurrent-ish appends must keep working and stay bounded.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				w.Write([]byte("xxxxxxxxxx"))
			}
		}()
	}
	wg.Wait()
	if len(w.String()) > 4096 {
		t.Fatalf("after concurrent writes len = %d", len(w.String()))
	}
}

func TestArchString(t *testing.T) {
	got, err := archString()
	if err != nil {
		t.Fatalf("archString on %s: %v", runtime.GOARCH, err)
	}
	switch runtime.GOARCH {
	case "amd64":
		if got != "64" {
			t.Fatalf("amd64 -> %q, want 64", got)
		}
	case "arm64":
		if got != "arm64-v8a" {
			t.Fatalf("arm64 -> %q, want arm64-v8a", got)
		}
	}
}

func writeExecutable(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestLookupXrayIgnoresCwdFile(t *testing.T) {
	tmp := t.TempDir()
	writeExecutable(t, filepath.Join(tmp, "cwd", "xray"))
	t.Chdir(filepath.Join(tmp, "cwd"))
	t.Setenv("PATH", "")
	t.Setenv("HOME", filepath.Join(tmp, "home"))
	m := NewManager()
	p, ok := m.lookupXray()
	if ok && !filepath.IsAbs(p) {
		t.Fatalf("lookup returned cwd-relative %q; a ./xray file must never win", p)
	}
	// PATH hit (absolute) must be found.
	binDir := filepath.Join(tmp, "bin")
	writeExecutable(t, filepath.Join(binDir, "xray"))
	t.Setenv("PATH", binDir)
	m2 := NewManager()
	p, ok = m2.lookupXray()
	if !ok || p != filepath.Join(binDir, "xray") {
		t.Fatalf("PATH lookup = %q,%v", p, ok)
	}
}

func TestLookupXrayCache(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cache := filepath.Join(home, ".local", "bin", "xray")
	writeExecutable(t, cache)
	t.Setenv("PATH", "")
	t.Setenv("HOME", home)
	m := NewManager()
	p, ok := m.lookupXray()
	if !ok || p != cache {
		t.Fatalf("cache lookup = %q,%v want %q", p, ok, cache)
	}
	// Non-executable cache file must be ignored.
	if err := os.Chmod(cache, 0o644); err != nil {
		t.Fatal(err)
	}
	m2 := NewManager()
	if p, ok := m2.lookupXray(); ok && p == cache {
		t.Fatalf("non-executable cache file accepted: %q", p)
	}
}

func TestFindFreePortMarksUsed(t *testing.T) {
	used := map[int]struct{}{}
	p1, err := findFreePort(used)
	if err != nil {
		t.Fatal(err)
	}
	if _, marked := used[p1]; !marked {
		t.Fatal("returned port not marked used")
	}
	p2, err := findFreePort(used)
	if err != nil {
		t.Fatal(err)
	}
	if p1 == p2 {
		t.Fatal("findFreePort returned same port twice")
	}
}

func TestAddOutboundConcurrentUniquePorts(t *testing.T) {
	m := NewManager()
	var wg sync.WaitGroup
	ports := make([]int, 64)
	errs := make([]error, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ob, err := ParseLink(fmt.Sprintf("trojan://pw@127.0.0.1:443?security=tls#n%d", i))
			if err != nil {
				errs[i] = err
				return
			}
			inst, err := m.AddOutbound(ob)
			if err == nil {
				ports[i] = inst.Port
			}
			errs[i] = err
		}(i)
	}
	wg.Wait()
	seen := map[int]bool{}
	for i := 0; i < 64; i++ {
		if errs[i] != nil {
			t.Fatalf("AddOutbound %d: %v", i, errs[i])
		}
		if seen[ports[i]] {
			t.Fatalf("duplicate port %d from concurrent AddOutbound", ports[i])
		}
		seen[ports[i]] = true
	}
	if len(m.usedPortsSnapshot()) != 64 {
		t.Fatalf("usedPorts = %d, want 64 entries tracked in manager", len(m.usedPortsSnapshot()))
	}
}

func TestHTTPDownloadAndVerify(t *testing.T) {
	payload := []byte("fake-zip-bytes")
	sum := sha256.Sum256(payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/file" {
			w.Write(payload)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "file")
	if err := httpDownloadFile(srv.URL+"/file", dest); err != nil {
		t.Fatal(err)
	}
	// Pinned-checksum verification: expected hex is compiled in, not fetched.
	if err := verifySHA256(dest, hex.EncodeToString(sum[:])); err != nil {
		t.Fatalf("good pinned checksum: %v", err)
	}
	if err := verifySHA256(dest, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("wrong pinned checksum: want mismatch error")
	}
	if err := httpDownloadFile(srv.URL+"/missing", filepath.Join(dir, "x")); err == nil {
		t.Fatal("404 download: want error")
	}
}

func TestHTTPDownloadFileContextCancel(t *testing.T) {
	started := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-r.Context().Done()
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	dest := filepath.Join(t.TempDir(), "out")
	errCh := make(chan error, 1)
	go func() { errCh <- httpDownloadFileContext(ctx, srv.URL, dest) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("download request never started")
	}
	cancel()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("canceled download returned nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled download did not return")
	}
}

func TestUnzipXray(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range map[string]string{"xray": "#!/bin/sh\n", "geoip.dat": "data", "sub/xray": "nested-wrong"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(body))
	}
	zw.Close()
	dir := t.TempDir()
	zp := filepath.Join(dir, "in.zip")
	os.WriteFile(zp, buf.Bytes(), 0o644)
	dest := filepath.Join(dir, "xray-out")
	if err := unzipXray(zp, dest); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(dest)
	if string(b) != "#!/bin/sh\n" {
		t.Fatalf("extracted %q, want top-level xray entry", b)
	}
	if err := unzipXray(filepath.Join(dir, "nope.zip"), dest); err == nil {
		t.Fatal("missing zip: want error")
	}
}

// realXrayBin skips the test when no xray binary is installed locally;
// CI/release runs must not depend on downloading one mid-test.
func realXrayBin(t *testing.T) string {
	t.Helper()
	m := NewManager()
	if p, ok := m.lookupXray(); ok {
		return p
	}
	t.Skip("xray binary not installed; skipping integration test")
	return ""
}

func TestQuarantineDropsOnlyPoison(t *testing.T) {
	bin := realXrayBin(t)
	m := NewManager()
	var entries []*entry
	for i, link := range []string{
		"trojan://pw@127.0.0.1:443?security=tls#good1",
		`vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?security=none&encryption=none&fm={"tcp":[{"type":"nosuchmask"}]}#poison`,
		"trojan://pw@127.0.0.1:443?security=tls#good2",
	} {
		ob, err := ParseLink(link)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, &entry{outbound: ob, port: 21000 + i, tag: ob.Tag})
	}
	got := m.quarantine(bin, entries)
	if len(got) != 2 {
		t.Fatalf("quarantine kept %d entries, want 2 good ones", len(got))
	}
	for _, e := range got {
		if e.tag == "poison" {
			t.Fatal("poison entry survived quarantine")
		}
	}
}

func TestManagerRestartsCrashedBatch(t *testing.T) {
	realXrayBin(t)
	m := NewManager()
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#crashme")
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
	if len(m.batchesSnapshot()) != 1 {
		t.Fatalf("batches = %d, want 1", len(m.batchesSnapshot()))
	}
	rb := m.batchesSnapshot()[0]
	if err := rb.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort("127.0.0.1", fmt.Sprint(inst.Port))
	// Wait until the port actually stops answering, so a lucky early dial
	// against the dying process cannot fake a restart.
	goneDeadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			break
		}
		c.Close()
		if time.Now().After(goneDeadline) {
			t.Fatal("port still answering 5s after Kill")
		}
		time.Sleep(50 * time.Millisecond)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond); err == nil {
			c.Close()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("xray port never came back after process kill (no restart supervision)")
}

// Test-only helpers (kept out of production code).
func (m *Manager) usedPortsSnapshot() map[int]struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[int]struct{}, len(m.usedPorts))
	for p := range m.usedPorts {
		out[p] = struct{}{}
	}
	return out
}

func (m *Manager) batchesSnapshot() []*runningBatch {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]*runningBatch(nil), m.batches...)
}

func TestXrayCachePathHomeUnset(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("HOME semantics differ off Linux")
	}
	t.Setenv("HOME", "")
	if p, ok := xrayCachePath(); ok {
		t.Fatalf("HOME unset: got %q, want no cache path", p)
	}
	t.Setenv("HOME", "relative")
	if p, ok := xrayCachePath(); ok {
		t.Fatalf("relative HOME: got %q, want no cwd-relative cache path", p)
	}
}
