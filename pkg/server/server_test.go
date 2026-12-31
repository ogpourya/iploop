package server

import (
	"bufio"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ogpourya/iploop/pkg/proxy"
)

// --- helpers ---

func startTestServer(t *testing.T, r *proxy.Rotator) (*Server, string) {
	t.Helper()
	s := NewServer(r, false, 10, 2, false, true)
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	go s.Serve()
	t.Cleanup(func() { s.Close() })
	return s, s.Addr()
}

// Echo SOCKS5 upstream: handshake, read request, then echo bytes back.
func startEchoSocks5(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				io.CopyN(io.Discard, c, int64(hdr[1]))
				c.Write([]byte{0x05, 0x00})
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				switch req[3] {
				case 0x01:
					io.CopyN(io.Discard, c, 4)
				case 0x03:
					l := make([]byte, 1)
					io.ReadFull(c, l)
					io.CopyN(io.Discard, c, int64(l[0]))
				case 0x04:
					io.CopyN(io.Discard, c, 16)
				}
				io.CopyN(io.Discard, c, 2)
				c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				c.SetDeadline(time.Time{})
				io.Copy(c, c) // echo until either side closes
			}(c)
		}
	}()
	return ln.Addr().String()
}

func tcpPair(t *testing.T) (client, serverSide net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			done <- c
		}
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	serverSide = <-done
	t.Cleanup(func() { client.Close(); serverSide.Close() })
	return client, serverSide
}

func oneProxyRotator(t *testing.T, url string) (*proxy.Rotator, *proxy.Proxy) {
	t.Helper()
	p, err := proxy.NewProxy(url)
	if err != nil {
		t.Fatal(err)
	}
	r := proxy.NewRotator(proxy.RotationSequential, false, 1)
	r.AddProxy(p)
	return r, p
}

func socksConnect(t *testing.T, c net.Conn, host string, port int) *bufio.Reader {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp := make([]byte, 2)
	if _, err := io.ReadFull(br, resp); err != nil {
		t.Fatalf("handshake read: %v", err)
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		t.Fatalf("handshake resp = %v", resp)
	}
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(br, head); err != nil {
		t.Fatalf("reply read: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("connect reply code = %d, want success", head[1])
	}
	// Drain the bind address + port so the stream is positioned at tunneled data.
	rest := 6
	if head[3] == 0x04 {
		rest = 18
	} else if head[3] == 0x03 {
		l := make([]byte, 1)
		if _, err := io.ReadFull(br, l); err != nil {
			t.Fatal(err)
		}
		rest = int(l[0]) + 2
	}
	buf := make([]byte, rest)
	io.ReadFull(br, buf)
	return br
}

// --- negotiate / readRequest ---

func TestNegotiateAcceptsNoAuthOnly(t *testing.T) {
	s := NewServer(proxy.NewRotator(proxy.RotationSequential, false, 1), false, 10, 2, false, true)
	// no-auth offered -> selected
	c2, s2 := tcpPair(t)
	errCh := make(chan error, 1)
	go func() { errCh <- s.negotiate(s2) }()
	c2.SetDeadline(time.Now().Add(3 * time.Second))
	c2.Write([]byte{0x05, 0x02, 0x02, 0x00})
	got := make([]byte, 2)
	if _, err := io.ReadFull(c2, got); err != nil {
		t.Fatal(err)
	}
	if got[0] != 0x05 || got[1] != 0x00 {
		t.Fatalf("negotiate resp = %v, want [05 00]", got)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	// none offered -> 0xFF then error
	c3, s3 := tcpPair(t)
	errCh2 := make(chan error, 1)
	go func() { errCh2 <- s.negotiate(s3) }()
	c3.SetDeadline(time.Now().Add(3 * time.Second))
	c3.Write([]byte{0x05, 0x01, 0x02})
	got = make([]byte, 2)
	if _, err := io.ReadFull(c3, got); err != nil {
		t.Fatal(err)
	}
	if got[1] != 0xFF {
		t.Fatalf("no acceptable auth resp = %v, want ff", got)
	}
	if err := <-errCh2; err == nil {
		t.Fatal("negotiate without no-auth: want error")
	}
}

func TestReadRequestForms(t *testing.T) {
	s := NewServer(proxy.NewRotator(proxy.RotationSequential, false, 1), false, 10, 2, false, true)
	cases := []struct {
		name string
		req  []byte
		want string
	}{
		{"ipv4", []byte{5, 1, 0, 1, 1, 2, 3, 4, 0x01, 0xBB}, "1.2.3.4:443"},
		{"domain", append(append([]byte{5, 1, 0, 3, 11}, "example.com"...), 0x00, 0x50), "example.com:80"},
		{"ipv6", []byte{5, 1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x1F, 0x90}, "[::1]:8080"},
	}
	for _, tc := range cases {
		c, srv := tcpPair(t)
		errCh := make(chan error, 1)
		var got string
		var reply byte
		go func() {
			var err error
			got, reply, err = s.readRequest(srv)
			errCh <- err
		}()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		c.Write(tc.req)
		if err := <-errCh; err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s: target = %q, want %q", tc.name, got, tc.want)
		}
		if reply != 0 {
			t.Fatalf("%s: reply code = %d, want 0 on success", tc.name, reply)
		}
	}
}

func TestReadRequestRejects(t *testing.T) {
	s := NewServer(proxy.NewRotator(proxy.RotationSequential, false, 1), false, 10, 2, false, true)
	cases := []struct {
		name string
		req  []byte
		code byte
	}{
		{"bind cmd", []byte{5, 2, 0, 1, 1, 2, 3, 4, 0, 80}, replyCmdNotSupp},
		{"bad atyp", []byte{5, 1, 0, 9, 0, 80}, replyAddrNotSupp},
		{"space in domain", append(append([]byte{5, 1, 0, 3, 7}, "a b.com"...), 0, 80), replyAddrNotSupp},
		{"crlf in domain", append(append([]byte{5, 1, 0, 3, 9}, "a.com\r\nX:1"...), 0, 80), replyAddrNotSupp},
		{"colon in domain", append(append([]byte{5, 1, 0, 3, 7}, "a:b.com"...), 0, 80), replyAddrNotSupp},
	}
	_ = cases
	for _, tc := range cases {
		c, srv := tcpPair(t)
		var got string
		var reply byte
		errCh := make(chan error, 1)
		go func() {
			var err error
			got, reply, err = s.readRequest(srv)
			errCh <- err
		}()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		c.Write(tc.req)
		if err := <-errCh; err == nil {
			t.Fatalf("%s: target %q accepted, want rejection", tc.name, got)
		}
		if reply != tc.code {
			t.Fatalf("%s: reply=%d want %d", tc.name, reply, tc.code)
		}
		// readRequest itself must not write anything; caller owns the single reply.
		c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		buf := make([]byte, 1)
		if n, _ := c.Read(buf); n > 0 {
			t.Fatalf("%s: readRequest wrote a reply itself (double-reply bug)", tc.name)
		}
	}
}

// --- handleConnection / relay / shutdown ---

func TestHandleConnectionBindGetsSingleReply(t *testing.T) {
	r, _ := oneProxyRotator(t, "socks5://127.0.0.1:1")
	_, addr := startTestServer(t, r)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	conn.Write([]byte{5, 1, 0})
	resp := make([]byte, 2)
	io.ReadFull(conn, resp)
	conn.Write([]byte{5, 2, 0, 1, 1, 2, 3, 4, 0, 80}) // BIND
	all, _ := io.ReadAll(conn)
	if len(all) != 10 {
		t.Fatalf("got %d reply bytes %v, want exactly one 10-byte reply", len(all), all)
	}
	if all[1] != replyCmdNotSupp {
		t.Fatalf("reply code = %d, want %d", all[1], replyCmdNotSupp)
	}
}

func TestEndToEndRelayAndCleanup(t *testing.T) {
	echo := startEchoSocks5(t)
	r, _ := oneProxyRotator(t, "socks5://"+echo)
	s, addr := startTestServer(t, r)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	br := socksConnect(t, conn, "example.com", 443)
	if _, err := conn.Write([]byte("hello-echo")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 10)
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if string(buf) != "hello-echo" {
		t.Fatalf("echo = %q", buf)
	}
	conn.Close()
	// Both client and target conns must be released by the server after relay.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.activeConnCount() == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("server still tracks %d conns after client disconnect (target leak)", s.activeConnCount())
}

func TestServerCloseUnblocksRelay(t *testing.T) {
	echo := startEchoSocks5(t)
	r, _ := oneProxyRotator(t, "socks5://"+echo)
	s, addr := startTestServer(t, r)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	socksConnect(t, conn, "example.com", 443)
	closed := make(chan struct{})
	go func() {
		s.Close()
		close(closed)
	}()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Server.Close hung on an idle relay (wg.Wait without closing conns)")
	}
}

// startHalfCloseSocks5 accepts one SOCKS5 session, then reads until the
// client closes its sending side and keeps its own write side open.
func startHalfCloseSocks5(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	t.Cleanup(func() {
		close(release)
		ln.Close()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				io.CopyN(io.Discard, c, int64(hdr[1]))
				c.Write([]byte{0x05, 0x00})
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				switch req[3] {
				case 0x01:
					io.CopyN(io.Discard, c, 4)
				case 0x03:
					l := make([]byte, 1)
					io.ReadFull(c, l)
					io.CopyN(io.Discard, c, int64(l[0]))
				case 0x04:
					io.CopyN(io.Discard, c, 16)
				}
				io.CopyN(io.Discard, c, 2)
				c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				c.SetDeadline(time.Time{})
				_, _ = io.Copy(io.Discard, c)
				<-release
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestRelayReleasesHalfClosedConnection(t *testing.T) {
	old := relayDrainTimeout
	relayDrainTimeout = 50 * time.Millisecond
	defer func() { relayDrainTimeout = old }()

	upstream := startHalfCloseSocks5(t)
	r, _ := oneProxyRotator(t, "socks5://"+upstream)
	s, addr := startTestServer(t, r)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	socksConnect(t, conn, "example.com", 443)
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s.Stats().ActiveConns.Load() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("server still has %d active conns after client closed (relay leaked)", s.Stats().ActiveConns.Load())
}

// --- connectToTarget ---

func TestConnectTimeoutUsesConfiguredDialTimeout(t *testing.T) {
	s := NewServer(proxy.NewRotator(proxy.RotationSequential, false, 1), false, 15000, 20, false, true)
	want := 3*20*time.Second + 2*15*time.Second
	if got := s.connectTimeout(); got != want {
		t.Fatalf("connectTimeout = %v, want %v (configured dial timeout and retry delay)", got, want)
	}
}

func TestConnectToTargetRetriesDifferentProxy(t *testing.T) {
	echo := startEchoSocks5(t)
	dead, _ := proxy.NewProxy("socks5://127.0.0.1:1") // nothing listens here
	good, _ := proxy.NewProxy("socks5://" + echo)
	r := proxy.NewRotator(proxy.RotationSequential, false, -1) // auto, skipDead off: the broken combo
	r.AddProxy(dead)
	r.AddProxy(good)
	s := NewServer(r, false, 1, 1, false, true)
	conn, used, err := s.connectToTarget("example.com:443")
	if err != nil {
		t.Fatalf("connectToTarget: %v (retry stuck on dead proxy?)", err)
	}
	defer conn.Close()
	if used != good {
		t.Fatalf("used = %s, want the healthy proxy", used)
	}
}

func TestConnectToTargetFailureReturnsLastProxy(t *testing.T) {
	dead, _ := proxy.NewProxy("socks5://127.0.0.1:1")
	r := proxy.NewRotator(proxy.RotationSequential, false, 1)
	r.AddProxy(dead)
	s := NewServer(r, false, 1, 1, false, true)
	_, used, err := s.connectToTarget("example.com:443")
	if err == nil {
		t.Fatal("want error dialing dead proxy")
	}
	if used != dead {
		t.Fatalf("used = %v, want last tried proxy so failure stats are recorded", used)
	}
}

// --- sendReply ---

func TestSendReplyForms(t *testing.T) {
	s := NewServer(proxy.NewRotator(proxy.RotationSequential, false, 1), false, 10, 2, false, true)
	read := func(addr *net.TCPAddr) []byte {
		c, srv := tcpPair(t)
		defer c.Close()
		done := make(chan []byte, 1)
		go func() {
			head := make([]byte, 4)
			if _, err := io.ReadFull(c, head); err != nil {
				done <- nil
				return
			}
			rest := 6 // ipv4 addr+port
			if head[3] == addrIPv6 {
				rest = 18
			}
			buf := append(head, make([]byte, rest)...)
			io.ReadFull(c, buf[4:])
			done <- buf
		}()
		if err := s.sendReply(srv, replySuccess, addr); err != nil {
			t.Fatal(err)
		}
		select {
		case b := <-done:
			return b
		case <-time.After(2 * time.Second):
			t.Fatal("sendReply wrote nothing")
			return nil
		}
	}
	b := read(nil)
	if len(b) != 10 || b[3] != addrIPv4 || b[4] != 0 || b[8] != 0 {
		t.Fatalf("nil addr reply = %v, want 10-byte zero v4", b)
	}
	b = read(&net.TCPAddr{IP: net.ParseIP("1.2.3.4"), Port: 443})
	if len(b) != 10 || b[3] != addrIPv4 || b[4] != 1 || b[7] != 4 || b[8] != 0x01 || b[9] != 0xBB {
		t.Fatalf("v4 reply = %v", b)
	}
	b = read(&net.TCPAddr{IP: net.ParseIP("::1"), Port: 443})
	if len(b) != 22 || b[3] != addrIPv6 || b[19] != 1 {
		t.Fatalf("v6 reply = %v (len %d)", b, len(b))
	}
}

// activeConnCount is a test-only helper (kept out of production code).
func (s *Server) activeConnCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}
