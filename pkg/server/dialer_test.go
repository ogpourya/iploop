package server

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ogpourya/iploop/pkg/proxy"
)

// startFakeSocks4 replies 0x5A to a well-formed request, records it.
func startFakeSocks4(t *testing.T, status byte, got *[]byte, mu *sync.Mutex) string {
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
				c.SetDeadline(time.Now().Add(5 * time.Second))
				req := make([]byte, 9)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				mu.Lock()
				*got = append([]byte(nil), req...)
				mu.Unlock()
				c.Write([]byte{0x00, status, 0, 0, 0, 0, 0, 0})
				io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// startAuthSocks5: username/password auth, succeeds only for wantUser/wantPass.
func startAuthSocks5(t *testing.T, wantUser, wantPass string, delay time.Duration) string {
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
				c.SetDeadline(time.Now().Add(5 * time.Second))
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				methods := make([]byte, int(hdr[1]))
				io.ReadFull(c, methods)
				c.Write([]byte{0x05, 0x02})
				av := make([]byte, 2)
				if _, err := io.ReadFull(c, av); err != nil {
					return
				}
				ub := make([]byte, int(av[1]))
				io.ReadFull(c, ub)
				pb := make([]byte, 1)
				io.ReadFull(c, pb)
				pw := make([]byte, int(pb[0]))
				io.ReadFull(c, pw)
				if string(ub) != wantUser || string(pw) != wantPass {
					c.Write([]byte{0x01, 0x01})
					return
				}
				c.Write([]byte{0x01, 0x00})
				req := make([]byte, 4)
				io.ReadFull(c, req)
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
				if delay > 0 {
					time.Sleep(delay)
				}
				c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func mustProxy(t *testing.T, url string) *proxy.Proxy {
	t.Helper()
	p, err := proxy.NewProxy(url)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDialSOCKS5Auth(t *testing.T) {
	addr := startAuthSocks5(t, "alice", "s3cret", 0)
	d := NewDialer(false, 2*time.Second, false, true)
	ctx := context.Background()
	good := mustProxy(t, "socks5://alice:s3cret@"+addr)
	conn, err := d.Dial(ctx, good, "example.com:443")
	if err != nil {
		t.Fatalf("good creds: %v", err)
	}
	conn.Close()
	bad := mustProxy(t, "socks5://alice:wrong@"+addr)
	if _, err := d.Dial(ctx, bad, "example.com:443"); err == nil {
		t.Fatal("wrong password: want auth error")
	}
}

func TestDialContextDeadlineCoversHandshake(t *testing.T) {
	addr := startAuthSocks5(t, "u", "p", 400*time.Millisecond) // slow connect-reply
	d := NewDialer(false, 10*time.Second, false, true)         // stage timeout generous
	p := mustProxy(t, "socks5://u:p@"+addr)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := d.Dial(ctx, p, "example.com:443")
	if err == nil {
		t.Fatal("ctx deadline 50ms vs 400ms handshake delay: want error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("dial took %v; context deadline not honored past TCP connect", elapsed)
	}
}

func TestDialSOCKS4(t *testing.T) {
	var got []byte
	var mu sync.Mutex
	addr := startFakeSocks4(t, 0x5A, &got, &mu)
	d := NewDialer(false, 2*time.Second, false, true)
	p := mustProxy(t, "socks4://"+addr)
	conn, err := d.Dial(context.Background(), p, "93.184.216.34:8080")
	if err != nil {
		t.Fatalf("socks4 dial: %v", err)
	}
	conn.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 9 || got[0] != 0x04 || got[1] != 0x01 {
		t.Fatalf("socks4 request = %v", got)
	}
	port := int(got[2])<<8 | int(got[3])
	if port != 8080 || net.IP(got[4:8]).String() != "93.184.216.34" {
		t.Fatalf("socks4 port/ip = %d/%v", port, net.IP(got[4:8]))
	}
}

func TestDialSOCKS4Rejected(t *testing.T) {
	var got []byte
	var mu sync.Mutex
	addr := startFakeSocks4(t, 0x5B, &got, &mu)
	d := NewDialer(false, 2*time.Second, false, true)
	p := mustProxy(t, "socks4://"+addr)
	if _, err := d.Dial(context.Background(), p, "127.0.0.1:443"); err == nil {
		t.Fatal("rejected socks4 (0x5B): want error")
	}
}

func TestHTTPConnectStatusErrors(t *testing.T) {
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
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n"))
				io.Copy(io.Discard, c)
			}(c)
		}
	}()
	d := NewDialer(false, 2*time.Second, false, true)
	p := mustProxy(t, "http://"+ln.Addr().String())
	_, err = d.Dial(context.Background(), p, "example.com:443")
	if err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("407 proxy: err = %v, want mention of 407", err)
	}
}

func TestHTTPConnectRejectsInjectedTarget(t *testing.T) {
	var mu sync.Mutex
	var firstLine string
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
				c.SetDeadline(time.Now().Add(3 * time.Second))
				br := bufio.NewReader(c)
				line, _ := br.ReadString('\n')
				mu.Lock()
				firstLine = line
				mu.Unlock()
				c.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
				io.Copy(io.Discard, c)
			}(c)
		}
	}()
	d := NewDialer(false, 2*time.Second, false, true)
	p := mustProxy(t, "http://"+ln.Addr().String())
	_, err = d.Dial(context.Background(), p, "example.com:443\r\nInjected: yes")
	if err == nil {
		t.Fatal("target with CRLF: want validation error before sending")
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if firstLine != "" {
		t.Fatalf("upstream received injected request line %q", firstLine)
	}
}

func TestHTTPConnectCapsHeaderFlood(t *testing.T) {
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
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				c.Write([]byte("HTTP/1.1 200 OK\r\nX-Flood: " + strings.Repeat("x", 64*1024)))
				io.Copy(io.Discard, c) // hold open, never newline
			}(c)
		}
	}()
	d := NewDialer(false, 30*time.Second, false, true)
	p := mustProxy(t, "http://"+ln.Addr().String())
	errCh := make(chan error, 1)
	go func() {
		_, err := d.Dial(context.Background(), p, "example.com:443")
		errCh <- err
	}()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("header flood: want error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("header flood: dial still blocked after 3s (unbounded header read; dial timeout is 30s)")
	}
}

func TestBufferedConnCloseWrite(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	srv := <-accepted
	defer srv.Close()
	bc := &bufferedConn{Conn: srv, r: bufio.NewReader(srv)}
	if err := bc.CloseWrite(); err != nil {
		t.Fatalf("bufferedConn.CloseWrite: %v", err)
	}
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := client.Read(buf); err == nil {
		t.Fatal("peer did not see EOF after CloseWrite")
	}
}

func TestDialSOCKS5AuthRejectsBadVersion(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		io.CopyN(io.Discard, c, int64(hdr[1]))
		c.Write([]byte{0x05, 0x02})
		av := make([]byte, 2)
		if _, err := io.ReadFull(c, av); err != nil {
			return
		}
		io.CopyN(io.Discard, c, int64(av[1]))
		pl := make([]byte, 1)
		if _, err := io.ReadFull(c, pl); err != nil {
			return
		}
		io.CopyN(io.Discard, c, int64(pl[0]))
		c.Write([]byte{0x05, 0x00}) // bad version: must be 0x01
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
		io.Copy(io.Discard, c)
	}()
	d := NewDialer(false, 2*time.Second, false, true)
	p := mustProxy(t, "socks5://u:p@"+ln.Addr().String())
	if _, err := d.Dial(context.Background(), p, "example.com:443"); err == nil {
		t.Fatal("SOCKS5 auth reply with version 0x05: want error")
	}
}

func TestDialSOCKS4RejectsBadVersion(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := io.ReadFull(c, make([]byte, 9)); err != nil {
			return
		}
		c.Write([]byte{0x01, 0x5A, 0, 0, 0, 0, 0, 0}) // bad version: must be 0x00
		io.Copy(io.Discard, c)
	}()
	d := NewDialer(false, 2*time.Second, false, true)
	p := mustProxy(t, "socks4://"+ln.Addr().String())
	if _, err := d.Dial(context.Background(), p, "127.0.0.1:443"); err == nil {
		t.Fatal("SOCKS4 reply with version 0x01: want error")
	}
}

func TestDialStageTimeoutBoundsDNS(t *testing.T) {
	oldResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}
	defer func() { net.DefaultResolver = oldResolver }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.Copy(io.Discard, c)
			}(c)
		}
	}()

	p := mustProxy(t, "http://"+ln.Addr().String())
	d := NewDialer(false, 100*time.Millisecond, false, false)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	if _, err := d.Dial(ctx, p, "example.com:443"); err == nil {
		t.Fatal("Dial with blocked DNS returned nil")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("DNS lookup used overall context (%v), want the 100ms dial stage timeout", elapsed)
	}
}

func TestResolveHost(t *testing.T) {
	d := NewDialer(false, time.Second, false, false)
	ip, err := d.resolveHost(context.Background(), "127.0.0.1")
	if err != nil || ip.String() != "127.0.0.1" {
		t.Fatalf("ip passthrough: %v %v", ip, err)
	}
	if _, err := d.resolveHost(context.Background(), "localhost"); err != nil {
		t.Fatalf("localhost: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.resolveHost(ctx, "localhost"); err == nil {
		t.Fatal("cancelled ctx: want error")
	}
}

func TestDialSOCKS5IPv6Target(t *testing.T) {
	addr := startFakeSocks5(t)
	d := NewDialer(false, 2*time.Second, false, true)
	p := mustProxy(t, "socks5://"+addr)
	conn, err := d.Dial(context.Background(), p, "[::1]:443")
	if err != nil {
		t.Fatalf("ipv6 target dial: %v", err)
	}
	conn.Close()
	_ = strconv.Itoa
}

// startFakeHTTPProxy reads one CONNECT request and replies with statusLine.
func startFakeHTTPProxy(t *testing.T, statusLine string) string {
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
				c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				c.Write([]byte(statusLine + "\r\n\r\n"))
				io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestHTTPStatusErrorIsSanitized(t *testing.T) {
	addr := startFakeHTTPProxy(t, "HTTP/1.1 407 \x1b[31m"+strings.Repeat("x", 500))
	d := NewDialer(false, 2*time.Second, false, true)
	p := mustProxy(t, "http://"+addr)
	_, err := d.Dial(context.Background(), p, "example.com:443")
	if err == nil {
		t.Fatal("407 with control characters: want error")
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\x1b\r\n") {
		t.Fatalf("proxy status error kept control characters: %q", msg)
	}
	if len(msg) > 300 {
		t.Fatalf("proxy status error not bounded: %d bytes", len(msg))
	}
}

func TestHTTPConnectBare200Accepted(t *testing.T) {
	addr := startFakeHTTPProxy(t, "HTTP/1.1 200")
	d := NewDialer(false, 2*time.Second, false, true)
	p := mustProxy(t, "http://"+addr)
	conn, err := d.Dial(context.Background(), p, "example.com:443")
	if err != nil {
		t.Fatalf("bare 200 (no reason phrase): %v", err)
	}
	conn.Close()
}

func TestDialSOCKS4aWhenNoDNS(t *testing.T) {
	var got []byte
	var mu sync.Mutex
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
				c.SetDeadline(time.Now().Add(5 * time.Second))
				hdr := make([]byte, 8)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				var host []byte
				if hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] == 1 { // SOCKS4a
					br := bufio.NewReader(c)
					readUntilNUL := func() []byte {
						var out []byte
						for {
							b, err := br.ReadByte()
							if err != nil || b == 0 {
								return out
							}
							out = append(out, b)
						}
					}
					readUntilNUL() // userid (empty)
					host = readUntilNUL()
				}
				mu.Lock()
				got = append(append([]byte(nil), hdr...), host...)
				mu.Unlock()
				c.Write([]byte{0x00, 0x5A, 0, 0, 0, 0, 0, 0})
				io.Copy(io.Discard, c)
			}(c)
		}
	}()
	d := NewDialer(false, 2*time.Second, false, true) // noDNS=true
	p := mustProxy(t, "socks4://"+ln.Addr().String())
	conn, err := d.Dial(context.Background(), p, "example.com:443")
	if err != nil {
		t.Fatalf("socks4a dial: %v", err)
	}
	conn.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(got) < 8+len("example.com") || got[4] != 0 || got[7] != 1 {
		t.Fatalf("socks4a header = %v, want 0.0.0.1 marker", got[:8])
	}
	if string(got[8:]) != "example.com" {
		t.Fatalf("socks4a hostname = %q, want example.com", got[8:])
	}
}
