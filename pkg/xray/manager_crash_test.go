package xray

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCrashRestartSkipsQuarantine(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "xray")
	script := `#!/usr/bin/env python3
import json, os, socket, sys
args = sys.argv[1:]
if "-test" in args:
    sys.exit(1 if os.path.exists(os.environ["BAD_TEST_FILE"]) else 0)
port = json.load(open(args[args.index("-c") + 1]))["inbounds"][0]["port"]
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen()
while True:
    c, _ = s.accept()
    c.close()
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "badtest")
	t.Setenv("BAD_TEST_FILE", marker)
	m := NewManager()
	m.binPath = bin
	m.restartBackoff = 50 * time.Millisecond
	m.crashWindow = time.Hour
	m.crashLimit = 5
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#requarantine")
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
	if err := os.WriteFile(marker, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := m.batchesSnapshot()[0]
	if err := old.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, b := range m.batchesSnapshot() {
			if b != old && len(b.entries) == 1 && b.entries[0].port == inst.Port {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("crash restart re-ran quarantine and lost the already-validated batch")
}

func TestCrashRestartKeepsPort(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "xray")
	script := `#!/usr/bin/env python3
import json, os, socket, sys
args = sys.argv[1:]
if "-test" in args:
    sys.exit(0)
path = args[args.index("-c") + 1]
port = json.load(open(path))["inbounds"][0]["port"]
fail_file = os.environ["FAIL_FILE"]
fail_port = open(fail_file).read().strip() if os.path.exists(fail_file) else ""
if str(port) == fail_port:
    sys.exit(1)
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen()
while True:
    c, _ = s.accept()
    c.close()
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	failFile := filepath.Join(dir, "failport")
	t.Setenv("FAIL_FILE", failFile)
	m := NewManager()
	m.binPath = bin
	m.restartBackoff = 50 * time.Millisecond
	m.crashWindow = time.Hour
	m.crashLimit = 5
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#holdport")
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
	if err := os.WriteFile(failFile, []byte(strconv.Itoa(inst.Port)), 0o644); err != nil {
		t.Fatal(err)
	}
	rb := m.batchesSnapshot()[0]
	if err := rb.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}

	// Old code reassigns a fresh port after the first failed restart and
	// starts a new batch. New code retries the old port and gives up.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, b := range m.batchesSnapshot() {
			if b != rb {
				t.Fatalf("crashed batch restarted on new port %d (old port %d)", b.entries[0].port, inst.Port)
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := len(m.batchesSnapshot()); n != 0 {
		t.Fatalf("batches after failed restart = %d, want 0", n)
	}
	lost := m.TakeLost()
	found := false
	for _, p := range lost {
		if p == inst.Port {
			found = true
		}
	}
	if !found {
		t.Fatalf("lost ports = %v, want old port %d", lost, inst.Port)
	}
}

func TestLaunchBatchRegistersWatcherBeforeReturn(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "xray")
	script := `#!/usr/bin/env python3
import json, socket, sys
args = sys.argv[1:]
if "-test" in args:
    sys.exit(0)
port = json.load(open(args[args.index("-c") + 1]))["inbounds"][0]["port"]
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen()
while True:
    c, _ = s.accept()
    c.close()
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	m := NewManager()
	m.binPath = bin
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#watchreg")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := m.AddOutbound(ob)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := m.launchBatch(bin, []*entry{{outbound: ob, port: inst.Port, tag: inst.Tag}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		m.watchWg.Wait()
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("launchBatch returned before registering its watcher")
	case <-time.After(50 * time.Millisecond):
	}
	go m.watchBatch(rb)
	m.StopAll()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watcher did not finish after StopAll")
	}
}

func TestStartContextHonorsCancel(t *testing.T) {
	m := NewManager()
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#cancel")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddOutbound(ob); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	err = m.StartContext(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("StartContext err = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("canceled StartContext took %v", elapsed)
	}
	m.StopAll()
}

func TestManagerRecordsLoss(t *testing.T) {
	m := NewManager()
	if m.HasLost() {
		t.Fatal("new manager reported a lost batch")
	}
	m.recordLost([]*entry{{port: 23456}})
	if !m.HasLost() {
		t.Fatal("manager did not remember a lost batch")
	}
	m.StopAll()
}

func TestStartContextCancelDuringStartupGrace(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "xray")
	script := `#!/usr/bin/env python3
import json, socket, sys
args = sys.argv[1:]
if "-test" in args:
    sys.exit(0)
port = json.load(open(args[args.index("-c") + 1]))["inbounds"][0]["port"]
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen()
while True:
    c, _ = s.accept()
    c.close()
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	m := NewManager()
	m.binPath = bin
	defer m.StopAll()
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#gracecancel")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := m.AddOutbound(ob)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(inst.Port)), 50*time.Millisecond)
			if err == nil {
				c.Close()
				// waitForPorts polls every 50ms, so 80ms lands inside its 100ms grace.
				time.Sleep(80 * time.Millisecond)
				cancel()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
	}()
	if err := m.StartContext(ctx); err == nil {
		t.Fatal("StartContext returned nil after cancellation during startup grace")
	}
	if n := len(m.batchesSnapshot()); n != 0 {
		t.Fatalf("batches after canceled StartContext = %d, want 0", n)
	}
}

func TestStartFailureWithoutBatchesIsRetryable(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "xray")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	m := NewManager()
	m.binPath = bin
	m.restartBackoff = 0
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#retry")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddOutbound(ob); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(); err == nil {
		t.Fatal("Start with failing xray binary returned nil")
	}
	if m.stopped.Load() {
		t.Fatal("failed Start with zero launched batches stopped the manager; cannot retry")
	}
	m.StopAll()
}

func TestLaunchBatchRejectsStoppedManager(t *testing.T) {
	m := NewManager()
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#stoppedbatch")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := m.AddOutbound(ob)
	if err != nil {
		t.Fatal(err)
	}
	m.StopAll()
	_, err = m.launchBatch("xray", []*entry{{outbound: ob, port: inst.Port, tag: inst.Tag}}, 0)
	if err == nil || !strings.Contains(err.Error(), "manager stopped") {
		t.Fatalf("launchBatch on stopped manager err = %v, want manager stopped", err)
	}
}

func TestLaunchWithRetryWrapperStopsStoppedManager(t *testing.T) {
	m := NewManager()
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#stopped")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := m.AddOutbound(ob)
	if err != nil {
		t.Fatal(err)
	}
	m.StopAll()
	if _, err := m.launchWithRetry("xray", []*entry{{outbound: ob, port: inst.Port, tag: inst.Tag}}, 0, 0); err == nil {
		t.Fatal("launchWithRetry on stopped manager returned nil error")
	}
}

func TestStartContextCancelStopsTestSubprocess(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "xray")
	script := `#!/usr/bin/env python3
import sys, time
if "-test" in sys.argv[1:]:
    time.sleep(0.5)
    sys.exit(1)
sys.exit(1)
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	m := NewManager()
	m.binPath = bin
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#slowtest")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddOutbound(ob); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	err = m.StartContext(ctx)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("StartContext returned nil after cancel")
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("canceled StartContext waited %v for xray -test subprocess", elapsed)
	}
	m.StopAll()
}

func TestInstancesKeepPortDuringCrashRestart(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "xray")
	script := `#!/usr/bin/env python3
import json, socket, sys, time
args = sys.argv[1:]
if "-test" in args:
    sys.exit(0)
port = json.load(open(args[args.index("-c") + 1]))["inbounds"][0]["port"]
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen()
time.sleep(0.15)
sys.exit(1)
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	m := NewManager()
	m.binPath = bin
	m.restartBackoff = time.Second
	m.crashWindow = time.Hour
	m.crashLimit = 5
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#snapshot")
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
	deadline := time.Now().Add(2 * time.Second)
	for len(m.batchesSnapshot()) != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(m.batchesSnapshot()) != 0 {
		t.Fatal("batch did not leave for its restart window")
	}
	insts := m.Instances()
	if len(insts) != 1 || insts[0].Port != inst.Port {
		t.Fatalf("Instances during restart = %v, want port %d", insts, inst.Port)
	}
}

func TestStartRejectsForeignListenerOnChosenPort(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "xray")
	script := `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "-test" ]; then exit 0; fi
done
sleep 0.05
exit 1
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	m := NewManager()
	m.binPath = bin
	ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#squat")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := m.AddOutbound(ob)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(inst.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	defer m.StopAll()
	if err := m.Start(); err == nil {
		t.Fatal("Start succeeded although xray never bound the port (foreign listener answered)")
	}
	if n := len(m.batchesSnapshot()); n != 0 {
		t.Fatalf("batches after failed Start = %d, want 0", n)
	}
}

func TestStartFailsWhenOneBatchFails(t *testing.T) {
	realXrayBin(t)
	m := NewManager()
	for i := 0; i < 100; i++ {
		ob, err := ParseLink("trojan://pw@127.0.0.1:443?security=tls#ok")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.AddOutbound(ob); err != nil {
			t.Fatal(err)
		}
	}
	poison, err := ParseLink(`vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?security=none&encryption=none&fm={"tcp":[{"type":"nosuchmask"}]}#poison`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddOutbound(poison); err != nil {
		t.Fatal(err)
	}
	defer m.StopAll()
	if err := m.Start(); err == nil {
		t.Fatal("Start returned nil although the second xray batch failed")
	}
	if n := len(m.batchesSnapshot()); n != 0 {
		t.Fatalf("batches after failed Start = %d, want 0 (started batches must be stopped)", n)
	}
}
