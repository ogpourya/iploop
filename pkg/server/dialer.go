package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ogpourya/iploop/pkg/proxy"
)

// errTargetFailed marks failures caused by the target (upstream says it
// cannot reach the destination), as opposed to failures of the proxy
// itself. Only the latter may mark a proxy dead.
var errTargetFailed = errors.New("target failed via proxy")

type Dialer struct {
	timeout    time.Duration
	trustProxy bool
	verbose    bool
	noDNS      bool
	dialer     *net.Dialer // safe for concurrent use; reused to avoid per-dial alloc
	tlsBase    *tls.Config // shared session cache; cloned per dial for ServerName
}

func NewDialer(trustProxy bool, timeout time.Duration, verbose bool, noDNS bool) *Dialer {
	d := &Dialer{
		timeout:    timeout,
		trustProxy: trustProxy,
		verbose:    verbose,
		noDNS:      noDNS,
		dialer:     &net.Dialer{Timeout: timeout},
		tlsBase: &tls.Config{
			InsecureSkipVerify: trustProxy, // #nosec
			ClientSessionCache: tls.NewLRUClientSessionCache(128),
		},
	}
	return d
}

func (d *Dialer) Dial(ctx context.Context, p *proxy.Proxy, target string) (net.Conn, error) {
	if d.verbose {
		fmt.Fprintf(os.Stderr, "Dialing proxy (tcp) %s\n", p.Address())
	}
	start := time.Now()
	conn, err := d.dialer.DialContext(ctx, "tcp", p.Address())
	if d.verbose {
		fmt.Fprintf(os.Stderr, "Dial proxy (tcp) %s took %v (err=%v)\n", p.Address(), time.Since(start), err)
	}
	if err != nil {
		return nil, err
	}

	// One deadline for the whole handshake chain (TCP + TLS + CONNECT/auth):
	// the earlier of the caller's context deadline and our stage timeout.
	deadline := time.Now().Add(d.timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)
	stageCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	// Dial owns conn until a sub-dialer succeeds: sub-dialers only return
	// errors, never close conn or clear the deadline themselves.
	var result net.Conn
	switch p.Type {
	case proxy.ProxyTypeHTTP:
		result, err = d.doHTTPConnect(stageCtx, conn, p, target, deadline)
	case proxy.ProxyTypeHTTPS:
		result, err = d.dialHTTPS(stageCtx, conn, p, target, deadline)
	case proxy.ProxyTypeSOCKS4:
		result, err = d.dialSOCKS4(stageCtx, conn, p, target)
	case proxy.ProxyTypeSOCKS5:
		result, err = d.dialSOCKS5(stageCtx, conn, p, target)
	default:
		err = fmt.Errorf("unsupported proxy type")
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return result, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// CloseWrite forwards the half-close the relay relies on; without it the
// embedded net.Conn interface hides the underlying TLS/TCP CloseWrite.
func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (d *Dialer) dialHTTPS(ctx context.Context, conn net.Conn, p *proxy.Proxy, target string, deadline time.Time) (net.Conn, error) {
	tlsConfig := d.tlsBase.Clone()
	tlsConfig.ServerName = p.Host

	tlsConn := tls.Client(conn, tlsConfig)
	_ = tlsConn.SetDeadline(deadline)

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS handshake failed: %w", err)
	}

	return d.doHTTPConnect(ctx, tlsConn, p, target, deadline)
}

// headerLineReader reads CRLF lines with a total byte cap so a hostile or
// broken proxy cannot make us buffer unbounded header data.
type headerLineReader struct {
	br        *bufio.Reader
	remaining int
}

func (r *headerLineReader) readLine() (string, error) {
	var line []byte
	for {
		frag, err := r.br.ReadSlice('\n')
		line = append(line, frag...)
		r.remaining -= len(frag)
		if r.remaining < 0 {
			return "", fmt.Errorf("proxy response headers too large")
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return string(line), err
	}
}

func (d *Dialer) doHTTPConnect(ctx context.Context, conn net.Conn, p *proxy.Proxy, target string, deadline time.Time) (net.Conn, error) {
	if d.verbose {
		fmt.Fprintf(os.Stderr, "Sending HTTP CONNECT to %s for %s\n", p.Address(), target)
	}
	start := time.Now()

	// Always split/validate: the target goes into a request line, so bytes
	// like CR/LF must never reach it (header injection into the upstream).
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("bad CONNECT target: %w", err)
	}
	if !d.noDNS {
		if ip, err := d.resolveHost(ctx, host); err == nil {
			host = ip.String()
		} else if d.verbose {
			fmt.Fprintf(os.Stderr, "DNS resolution failed for %s: %v, falling back to hostname\n", host, err)
		}
	}
	target = net.JoinHostPort(host, port)

	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if p.ProxyAuth != "" {
		req += "Proxy-Authorization: " + p.ProxyAuth + "\r\n"
	}
	req += "\r\n"

	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, err
	}

	br := bufio.NewReader(conn)
	lr := &headerLineReader{br: br, remaining: 32 * 1024}
	// Manual response parsing to avoid net/http overhead/buffering issues
	line, err := lr.readLine()
	if err != nil {
		return nil, err
	}
	status := ""
	if fields := strings.Fields(line); len(fields) >= 2 {
		status = fields[1]
	}
	if status != "200" {
		statusLine := strings.TrimSpace(line)
		if len(statusLine) > 200 {
			statusLine = statusLine[:200]
		}
		if status == "407" { // proxy authentication required: proxy's fault
			return nil, fmt.Errorf("HTTP proxy returned: %q", statusLine)
		}
		return nil, fmt.Errorf("%w: HTTP proxy returned: %q", errTargetFailed, statusLine)
	}

	// Read until empty line (end of headers)
	for {
		line, err = lr.readLine()
		if err != nil {
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}

	if d.verbose {
		fmt.Fprintf(os.Stderr, "HTTP CONNECT handshake with %s took %v\n", p.Address(), time.Since(start))
	}

	return &bufferedConn{Conn: conn, r: br}, nil
}

func (d *Dialer) dialSOCKS4(ctx context.Context, conn net.Conn, p *proxy.Proxy, target string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errTargetFailed, err)
	}
	if host == "" || len(host) > 255 {
		return nil, fmt.Errorf("%w: invalid host", errTargetFailed)
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return nil, fmt.Errorf("%w: SOCKS4 does not support IPv6", errTargetFailed)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: invalid port", errTargetFailed)
	}

	// SOCKS4 needs an IPv4 literal; with noDNS the SOCKS4a form
	// (0.0.0.1 + hostname) lets the proxy resolve instead of leaking
	// the name to the local resolver.
	var req []byte
	if ip := net.ParseIP(host); ip != nil {
		ip4 := ip.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("%w: no IPv4 for %s", errTargetFailed, host)
		}
		req = []byte{0x04, 0x01, byte(port >> 8), byte(port)} // #nosec
		req = append(req, ip4...)
		req = append(req, 0) // NUL-terminated empty userid
	} else if d.noDNS {
		req = []byte{0x04, 0x01, byte(port >> 8), byte(port), 0, 0, 0, 1} // #nosec
		req = append(req, 0)                                              // NUL-terminated empty userid
		req = append(req, host...)
		req = append(req, 0)
	} else {
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("%w: resolve failed: %s", errTargetFailed, host)
		}
		var ip4 net.IP
		for _, addr := range ips {
			if v4 := addr.To4(); v4 != nil {
				ip4 = v4
				break
			}
		}
		if ip4 == nil {
			return nil, fmt.Errorf("%w: no IPv4 for %s", errTargetFailed, host)
		}
		req = []byte{0x04, 0x01, byte(port >> 8), byte(port)} // #nosec
		req = append(req, ip4...)
		req = append(req, 0) // NUL-terminated empty userid
	}

	if _, err = conn.Write(req); err != nil {
		return nil, err
	}

	var resp [8]byte
	if _, err = io.ReadFull(conn, resp[:]); err != nil {
		return nil, err
	}

	if resp[0] != 0x00 {
		return nil, fmt.Errorf("bad SOCKS4 response version: %d", resp[0])
	}
	if resp[1] != 0x5A {
		return nil, fmt.Errorf("%w: SOCKS4 rejected: %d", errTargetFailed, resp[1])
	}

	return conn, nil
}

func (d *Dialer) resolveHost(ctx context.Context, host string) (net.IP, error) {
	ip := net.ParseIP(host)
	if ip != nil {
		return ip, nil
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve failed: %s", host)
	}
	return ips[0], nil
}

func (d *Dialer) dialSOCKS5(ctx context.Context, conn net.Conn, p *proxy.Proxy, target string) (net.Conn, error) {

	var methods []byte
	if p.Username != "" {
		methods = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		methods = []byte{0x05, 0x01, 0x00}
	}

	if _, err := conn.Write(methods); err != nil {
		return nil, err
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return nil, err
	}

	if resp[0] != 0x05 {
		return nil, fmt.Errorf("bad SOCKS5 version")
	}

	if resp[1] == 0x02 {
		if err := d.socks5Auth(conn, p.Username, p.Password); err != nil {
			return nil, err
		}
	} else if resp[1] != 0x00 {
		return nil, fmt.Errorf("auth not supported: %d", resp[1])
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid port")
	}

	if len(host) > 255 {
		return nil, fmt.Errorf("hostname too long")
	}

	if !d.noDNS {
		if ip, err := d.resolveHost(ctx, host); err == nil {
			host = ip.String()
		} else if d.verbose {
			fmt.Fprintf(os.Stderr, "DNS resolution failed for %s: %v, falling back to domain name\n", host, err)
		}
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)

	ip := net.ParseIP(host)
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		req = append(req, 0x03, byte(len(host))) // #nosec
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port)) // #nosec

	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}

	if hdr[0] != 0x05 {
		return nil, fmt.Errorf("bad SOCKS5 response")
	}

	if hdr[1] != 0x00 {
		return nil, fmt.Errorf("%w: SOCKS5 failed: %d", errTargetFailed, hdr[1])
	}

	if err := d.consumeBoundAddr(conn, hdr[3]); err != nil {
		return nil, err
	}

	return conn, nil
}

func (d *Dialer) consumeBoundAddr(conn net.Conn, atyp byte) error {
	switch atyp {
	case 0x01:
		var buf [6]byte
		_, err := io.ReadFull(conn, buf[:])
		return err
	case 0x03:
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return err
		}
		dlen := int(lenBuf[0])
		buf := make([]byte, dlen+2)
		_, err := io.ReadFull(conn, buf)
		return err
	case 0x04:
		var buf [18]byte
		_, err := io.ReadFull(conn, buf[:])
		return err
	default:
		return fmt.Errorf("unknown atyp: %d", atyp)
	}
}

func (d *Dialer) socks5Auth(conn net.Conn, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 {
		return fmt.Errorf("username or password too long")
	}
	req := make([]byte, 3+len(user)+len(pass))
	req[0] = 0x01
	req[1] = byte(len(user)) // #nosec
	copy(req[2:], user)
	req[2+len(user)] = byte(len(pass)) // #nosec
	copy(req[3+len(user):], pass)

	if _, err := conn.Write(req); err != nil {
		return err
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}

	if resp[0] != 0x01 || resp[1] != 0x00 {
		return fmt.Errorf("auth failed")
	}
	return nil
}
