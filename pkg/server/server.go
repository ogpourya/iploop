// Package server implements the SOCKS5 listener.
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ogpourya/iploop/pkg/proxy"
)

const (
	socks5Version    = 0x05
	authNone         = 0x00
	authNoAccept     = 0xFF
	cmdConnect       = 0x01
	addrIPv4         = 0x01
	addrDomain       = 0x03
	addrIPv6         = 0x04
	replySuccess     = 0x00
	replyGeneralFail = 0x01
	replyHostUnreach = 0x04
	replyCmdNotSupp  = 0x07
	replyAddrNotSupp = 0x08
)

type Stats struct {
	TotalRequests   atomic.Int64
	ActiveConns     atomic.Int64
	SuccessRequests atomic.Int64
	FailedRequests  atomic.Int64
}

type Server struct {
	listener   net.Listener
	rotator    *proxy.Rotator
	dialer     *Dialer
	stats      *Stats
	retryDelay time.Duration
	bufPool    sync.Pool
	handshake  sync.Pool
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	verbose    bool
	mu         sync.Mutex
	conns      map[net.Conn]struct{} // live client + target conns, closed by Close
	closed     bool                  // guarded by mu; set by Close
	maxConns   int                   // cap on simultaneous conns; excess closed at once
}

func NewServer(rotator *proxy.Rotator, trustProxy bool, retryDelay int, dialTimeout int, verbose bool, noDNS bool) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		rotator:    rotator,
		dialer:     NewDialer(trustProxy, time.Duration(dialTimeout)*time.Second, verbose, noDNS),
		stats:      &Stats{},
		retryDelay: time.Duration(retryDelay) * time.Millisecond,
		bufPool: sync.Pool{
			New: func() interface{} {
				buf := make([]byte, 32*1024)
				return &buf
			},
		},
		handshake: sync.Pool{
			New: func() interface{} {
				buf := make([]byte, 262)
				return &buf
			},
		},
		ctx:      ctx,
		cancel:   cancel,
		verbose:  verbose,
		conns:    make(map[net.Conn]struct{}),
		maxConns: 1024,
	}
}

func (s *Server) Stats() *Stats {
	return s.stats
}

func (s *Server) Addr() string {
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

func (s *Server) Listen(addr string) error {
	lc := net.ListenConfig{
		Control:   setSocketOptions,
		KeepAlive: 60 * time.Second, // reap half-open client conns in minutes, not hours
	}
	var err error
	s.listener, err = lc.Listen(s.ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("listen failed: %w", err)
	}
	return nil
}

func (s *Server) Serve() error {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			// Back off: transient errors (e.g. EMFILE) would otherwise spin at 100% CPU.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if s.stats.ActiveConns.Add(1) > int64(s.maxConns) {
			s.stats.ActiveConns.Add(-1)
			_ = conn.Close()
			continue
		}
		if !s.registerClient(conn) { // shutting down; do not let this conn escape Close
			s.stats.ActiveConns.Add(-1)
			_ = conn.Close()
			continue
		}
		go s.handleConnection(conn)
	}
}

// registerClient tracks a client connection and its handler waiter under one
// lock, so Close can never return before a concurrently accepted handler.
func (s *Server) registerClient(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	s.wg.Add(1)
	return true
}

// addConn tracks a target/relay connection for shutdown closing. It reports
// false once Close has begun, so a connection accepted concurrently with
// Close is rejected by the caller instead of escaping the snapshot below.
func (s *Server) addConn(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) removeConn(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) Close() error {
	s.cancel()
	if s.listener != nil {
		_ = s.listener.Close()
	}
	// Close live conns so relay goroutines blocked on them can return;
	// without this wg.Wait hangs on the first long-lived tunnel.
	s.mu.Lock()
	s.closed = true
	live := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		live = append(live, c)
	}
	s.mu.Unlock()
	for _, c := range live {
		_ = c.Close()
	}
	s.wg.Wait()
	return nil
}

func (s *Server) handleConnection(conn net.Conn) {
	// Serve already registered conn; registration has exactly one owner.
	defer func() {
		_ = conn.Close()
		s.removeConn(conn)
		s.stats.ActiveConns.Add(-1)
		s.wg.Done()
	}()

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	if err := s.negotiate(conn); err != nil {
		return
	}

	target, replyCode, err := s.readRequest(conn)
	if err != nil {
		if replyCode != 0 {
			_ = s.sendReply(conn, replyCode, nil)
		}
		return
	}

	_ = conn.SetDeadline(time.Time{})
	s.stats.TotalRequests.Add(1)

	s.handleNormal(conn, target)
}

func (s *Server) handleNormal(conn net.Conn, target string) {
	start := time.Now()
	targetConn, usedProxy, err := s.connectToTarget(target)
	latency := time.Since(start)

	if s.verbose {
		fmt.Fprintf(os.Stderr, "Connect to target %s took %v (success: %v)\n", target, latency, err == nil)
	}

	if err != nil {
		s.stats.FailedRequests.Add(1)
		_ = s.sendReply(conn, replyHostUnreach, nil)
		return
	}

	// Relay (or the reply below) owns targetConn from here on; always close
	// it, including when writing the success reply fails. If shutdown has
	// begun, registration fails and the conn must not enter the relay.
	if !s.addConn(targetConn) {
		_ = targetConn.Close()
		return
	}
	defer func() {
		_ = targetConn.Close()
		s.removeConn(targetConn)
	}()

	s.stats.SuccessRequests.Add(1)
	if usedProxy != nil {
		s.rotator.MarkAlive(usedProxy) // a working dial clears any dead flag
	}

	var bindAddr *net.TCPAddr
	if addr, ok := targetConn.LocalAddr().(*net.TCPAddr); ok {
		bindAddr = addr
	}
	if err := s.sendReply(conn, replySuccess, bindAddr); err != nil {
		return
	}

	s.relay(conn, targetConn)
}

func (s *Server) negotiate(conn net.Conn) error {
	start := time.Now()
	bufp := s.handshake.Get().(*[]byte)
	defer s.handshake.Put(bufp)
	buf := *bufp

	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return err
	}
	if buf[0] != socks5Version {
		return fmt.Errorf("bad socks version")
	}
	nmethods := int(buf[1])
	if _, err := io.ReadFull(conn, buf[:nmethods]); err != nil {
		return err
	}
	for i := 0; i < nmethods; i++ {
		if buf[i] == authNone {
			if _, err := conn.Write([]byte{socks5Version, authNone}); err != nil {
				return err
			}
			if s.verbose {
				fmt.Fprintf(os.Stderr, "SOCKS5 negotiate took %v\n", time.Since(start))
			}
			return nil
		}
	}
	_, _ = conn.Write([]byte{socks5Version, authNoAccept})
	return fmt.Errorf("no acceptable auth")
}

// readRequest parses a SOCKS5 request. On error it returns the reply code
// the caller should send exactly once (0 = send nothing, peer is gone).
func (s *Server) readRequest(conn net.Conn) (string, byte, error) {
	bufp := s.handshake.Get().(*[]byte)
	defer s.handshake.Put(bufp)
	buf := *bufp

	if _, err := io.ReadFull(conn, buf[:4]); err != nil {
		return "", 0, err
	}
	if buf[0] != socks5Version {
		return "", replyGeneralFail, fmt.Errorf("bad version")
	}
	if buf[1] != cmdConnect {
		return "", replyCmdNotSupp, fmt.Errorf("unsupported cmd")
	}

	var host string
	switch buf[3] {
	case addrIPv4:
		if _, err := io.ReadFull(conn, buf[:4]); err != nil {
			return "", 0, err
		}
		host = net.IP(buf[:4]).String()
	case addrDomain:
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			return "", 0, err
		}
		dlen := int(buf[0])
		if _, err := io.ReadFull(conn, buf[:dlen]); err != nil {
			return "", 0, err
		}
		host = string(buf[:dlen])
		if !validDomain(host) {
			return "", replyAddrNotSupp, fmt.Errorf("invalid domain %q", host)
		}
	case addrIPv6:
		if _, err := io.ReadFull(conn, buf[:16]); err != nil {
			return "", 0, err
		}
		host = net.IP(buf[:16]).String()
	default:
		return "", replyAddrNotSupp, fmt.Errorf("bad addr type")
	}

	if _, err := io.ReadFull(conn, buf[:2]); err != nil {
		return "", 0, err
	}
	port := int(buf[0])<<8 | int(buf[1])
	if port < 1 || port > 65535 {
		return "", replyAddrNotSupp, fmt.Errorf("invalid port %d", port)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), 0, nil
}

// validDomain allows only hostname-safe bytes; anything else (space, CR/LF,
// colon, slash) could break out of the CONNECT line built downstream.
func validDomain(host string) bool {
	if host == "" || len(host) > 255 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func (s *Server) sendReply(conn net.Conn, reply byte, addr *net.TCPAddr) error {
	var resp [22]byte
	resp[0] = socks5Version
	resp[1] = reply
	resp[2] = 0x00

	n := 4
	if addr != nil {
		if ip4 := addr.IP.To4(); ip4 != nil {
			resp[3] = addrIPv4
			copy(resp[4:8], ip4)
			n = 8
		} else if ip6 := addr.IP.To16(); ip6 != nil {
			resp[3] = addrIPv6
			copy(resp[4:20], ip6)
			n = 20
		}
		resp[n] = byte(addr.Port >> 8) // #nosec
		resp[n+1] = byte(addr.Port)    // #nosec
		n += 2
	} else {
		resp[3] = addrIPv4
		// All other bytes are already 0 from var resp [22]byte
		n = 10
	}

	_, err := conn.Write(resp[:n])
	return err
}

const connectAttempts = 3

func (s *Server) connectTimeout() time.Duration {
	return time.Duration(connectAttempts)*s.dialer.timeout + time.Duration(connectAttempts-1)*s.retryDelay
}

func (s *Server) connectToTarget(target string) (net.Conn, *proxy.Proxy, error) {
	ctx, cancel := context.WithTimeout(s.ctx, s.connectTimeout())
	defer cancel()

	maxRetries := connectAttempts
	var lastErr error
	var lastProxy *proxy.Proxy

	for i := 0; i < maxRetries; i++ {
		p, err := s.rotator.Next()
		if err != nil {
			if i == 0 {
				return nil, nil, err
			}
			break
		}
		lastProxy = p

		if s.verbose {
			fmt.Fprintf(os.Stderr, "Trying proxy %s for %s (attempt %d/%d)\n", p, target, i+1, maxRetries)
		}

		conn, err := s.dialer.Dial(ctx, p, target)
		if err == nil {
			if s.verbose {
				fmt.Fprintf(os.Stderr, "Using proxy %s for %s\n", p, target)
			}
			return conn, p, nil
		}

		if s.verbose {
			fmt.Fprintf(os.Stderr, "Failed to connect via proxy %s to %s: %v\n", p, target, err)
		}
		lastErr = err
		// A target-side failure (upstream reached the proxy fine but
		// cannot reach the destination) must not poison a healthy proxy.
		if !errors.Is(err, errTargetFailed) {
			s.rotator.MarkDead(p)
		}

		if i < maxRetries-1 {
			select {
			case <-ctx.Done():
				return nil, lastProxy, ctx.Err()
			case <-time.After(s.retryDelay):
			}
		}
	}

	return nil, lastProxy, lastErr
}

// relayDrainTimeout bounds a half-closed connection after one direction ends.
var relayDrainTimeout = 30 * time.Second

func (s *Server) relay(client, target net.Conn) {
	buf1 := s.bufPool.Get().(*[]byte)
	buf2 := s.bufPool.Get().(*[]byte)
	defer s.bufPool.Put(buf1)
	defer s.bufPool.Put(buf2)

	done := make(chan struct{}, 2)
	copyDir := func(dst, src net.Conn, buf []byte) {
		_, _ = io.CopyBuffer(dst, src, buf)
		if tc, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}

	go copyDir(target, client, *buf1)
	go copyDir(client, target, *buf2)

	<-done
	timer := time.NewTimer(relayDrainTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		_ = client.Close()
		_ = target.Close()
		<-done
	}
}
