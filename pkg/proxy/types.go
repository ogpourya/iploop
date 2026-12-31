package proxy

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type ProxyType int

const (
	ProxyTypeHTTP ProxyType = iota
	ProxyTypeHTTPS
	ProxyTypeSOCKS4
	ProxyTypeSOCKS5
)

func (t ProxyType) String() string {
	switch t {
	case ProxyTypeHTTP:
		return "HTTP"
	case ProxyTypeHTTPS:
		return "HTTPS"
	case ProxyTypeSOCKS4:
		return "SOCKS4"
	case ProxyTypeSOCKS5:
		return "SOCKS5"
	default:
		return "UNKNOWN"
	}
}

type Proxy struct {
	Type      ProxyType
	Host      string
	Port      string
	Username  string
	Password  string
	ProxyAuth string // precomputed "Basic ..." header, empty when credless
	addr      string // precomputed "host:port", see Address

	alive  atomic.Bool
	deadAt atomic.Int64 // unixnano when marked dead, 0 while alive
}

func NewProxy(rawURL string) (*Proxy, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, fmt.Errorf("empty proxy URL")
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		// Do not wrap: *url.Error echoes the full raw URL, credentials
		// included, into logs.
		return nil, fmt.Errorf("invalid proxy URL")
	}

	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("missing hostname")
	}
	if len(host) > 253 {
		return nil, fmt.Errorf("hostname too long")
	}
	for _, c := range host {
		if c < 0x20 || c == 0x7f {
			return nil, fmt.Errorf("invalid hostname")
		}
	}

	p := &Proxy{
		Host: host,
		Port: u.Port(),
	}
	p.alive.Store(true)

	if u.User != nil {
		p.Username = u.User.Username()
		p.Password, _ = u.User.Password()
		if p.Username != "" {
			p.ProxyAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(p.Username+":"+p.Password))
		}
	}

	switch strings.ToLower(u.Scheme) {
	case "http":
		p.Type = ProxyTypeHTTP
		if p.Port == "" {
			p.Port = "80"
		}
	case "https":
		p.Type = ProxyTypeHTTPS
		if p.Port == "" {
			p.Port = "443"
		}
	case "socks4":
		p.Type = ProxyTypeSOCKS4
		if p.Port == "" {
			p.Port = "1080"
		}
	case "socks5":
		p.Type = ProxyTypeSOCKS5
		if p.Port == "" {
			p.Port = "1080"
		}
	default:
		return nil, fmt.Errorf("unsupported proxy scheme: %s", u.Scheme)
	}
	if p.Port != "" {
		pn, err := strconv.Atoi(p.Port)
		if err != nil || pn < 1 || pn > 65535 {
			return nil, fmt.Errorf("invalid port")
		}
	}
	p.addr = net.JoinHostPort(host, p.Port)

	return p, nil
}

func (p *Proxy) Address() string {
	return p.addr
}

func (p *Proxy) String() string {
	return fmt.Sprintf("%s://%s", strings.ToLower(p.Type.String()), p.addr)
}

// key is the identity used for dedup/matching; unlike String it includes
// credentials, so same-host logins with different passwords stay distinct.
func (p *Proxy) key() string {
	return strings.ToLower(p.Type.String()) + "|" +
		strconv.Itoa(len(p.addr)) + "|" + p.addr + "|" +
		strconv.Itoa(len(p.Username)) + "|" + p.Username + "|" +
		strconv.Itoa(len(p.Password)) + "|" + p.Password
}

func (p *Proxy) MarkDead() {
	if p.alive.CompareAndSwap(true, false) {
		p.deadAt.Store(time.Now().UnixNano())
	}
}

func (p *Proxy) MarkAlive() {
	p.alive.Store(true)
	p.deadAt.Store(0)
}

func (p *Proxy) IsAlive() bool {
	return p.alive.Load()
}

// eligible reports whether the proxy may be picked at now: alive, or dead
// long enough ago that a retry is due (delay is the rotator's revive delay).
func (p *Proxy) eligible(now time.Time, delay time.Duration) bool {
	if p.alive.Load() {
		return true
	}
	deadAt := p.deadAt.Load()
	return deadAt > 0 && now.UnixNano()-deadAt >= int64(delay)
}
