package server

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ogpourya/iploop/pkg/proxy"
)

func TestSuccessfulDialMarksProxyAlive(t *testing.T) {
	echo := startEchoSocks5(t)
	p, _ := proxy.NewProxy("socks5://" + echo)
	r := proxy.NewRotator(proxy.RotationSequential, true, 1)
	r.SetReviveDelay(20 * time.Millisecond)
	r.AddProxy(p)
	r.MarkDead(p)
	if p.IsAlive() {
		t.Fatal("setup: proxy should be dead")
	}
	time.Sleep(30 * time.Millisecond) // past revive delay: eligible again

	_, addr := startTestServer(t, r)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	br := socksConnect(t, conn, "example.com", 443)
	conn.Write([]byte("x"))
	buf := make([]byte, 1)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if !p.IsAlive() {
		t.Fatal("proxy dialed successfully after revival but IsAlive still false (nothing marks it alive on success)")
	}
	if r.AliveCount() != 1 {
		t.Fatalf("AliveCount = %d, want 1 after successful revival", r.AliveCount())
	}
}

func TestMaxConnsCapRejectsExcess(t *testing.T) {
	echo := startEchoSocks5(t)
	r, _ := oneProxyRotator(t, "socks5://"+echo)
	s := NewServer(r, false, 10, 2, false, true)
	s.maxConns = 2
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	go s.Serve()
	t.Cleanup(func() { s.Close() })
	addr := s.Addr()

	held := make([]net.Conn, 0, 2)
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		socksConnect(t, c, "example.com", 443)
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()

	third, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	third.SetDeadline(time.Now().Add(3 * time.Second))
	third.Write([]byte{0x05, 0x01, 0x00})
	buf := make([]byte, 2)
	if _, err := io.ReadFull(third, buf); err == nil {
		t.Fatal("third connection beyond cap was served; want immediate close")
	}
}

func TestAddConnAfterCloseRejected(t *testing.T) {
	s := NewServer(proxy.NewRotator(proxy.RotationSequential, false, 1), false, 10, 2, false, true)
	s.Close()
	_, srv := tcpPair(t)
	if s.addConn(srv) {
		t.Fatal("addConn after Close returned true; late conn would escape the close snapshot")
	}
}

func TestRegisterClientWaitsForHandler(t *testing.T) {
	s := NewServer(proxy.NewRotator(proxy.RotationSequential, false, 1), false, 10, 2, false, true)
	_, srv := tcpPair(t)
	if !s.registerClient(srv) {
		t.Fatal("registerClient on open server returned false")
	}
	closeDone := make(chan struct{})
	go func() {
		_ = s.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
		t.Fatal("Close returned before the registered handler called Done")
	case <-time.After(50 * time.Millisecond):
	}
	s.wg.Done()
	select {
	case <-closeDone:
	case <-time.After(time.Second):
		t.Fatal("Close did not return after handler Done")
	}
	_, late := tcpPair(t)
	if s.registerClient(late) {
		t.Fatal("registerClient after Close returned true")
	}
}

func TestSOCKS4TargetErrorsDoNotMarkProxyDead(t *testing.T) {
	var got []byte
	var mu sync.Mutex
	addr := startFakeSocks4(t, 0x5A, &got, &mu)
	p := mustProxy(t, "socks4://"+addr)
	r := proxy.NewRotator(proxy.RotationSequential, false, 1)
	r.AddProxy(p)
	s := NewServer(r, false, 10, 2, false, true)
	defer s.Close()
	if _, _, err := s.connectToTarget("[::1]:443"); err == nil {
		t.Fatal("SOCKS4 IPv6 target: want error")
	}
	if !p.IsAlive() {
		t.Fatal("SOCKS4 proxy marked dead for a target that SOCKS4 cannot carry")
	}
}

func TestTargetFailureDoesNotMarkProxyDead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		line  string
		alive bool
	}{
		{"503 target down", "HTTP/1.1 503 Service Unavailable", true},
		{"407 proxy auth", "HTTP/1.1 407 Proxy Authentication Required", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := startFakeHTTPProxy(t, tc.line)
			r, p := oneProxyRotator(t, "http://"+addr)
			s := NewServer(r, false, 0, 2, false, true)
			defer s.Close()
			if _, _, err := s.connectToTarget("example.com:443"); err == nil {
				t.Fatal("want dial error")
			}
			if p.IsAlive() != tc.alive {
				t.Fatalf("%s: proxy alive=%v, want %v", tc.name, p.IsAlive(), tc.alive)
			}
		})
	}
}
