package xray

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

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
	if err := m.Start(); err == nil {
		m.StopAll()
		t.Fatal("Start returned nil although the second xray batch failed")
	}
	m.StopAll()
	if n := len(m.batchesSnapshot()); n != 0 {
		t.Fatalf("batches after failed Start = %d, want 0", n)
	}
}
