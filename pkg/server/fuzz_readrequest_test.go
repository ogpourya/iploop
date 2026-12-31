package server

import (
	"bufio"
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/ogpourya/iploop/pkg/proxy"
)

type fuzzConn struct {
	*bytes.Reader
}

func (f *fuzzConn) Write(p []byte) (int, error)      { return len(p), nil }
func (f *fuzzConn) Close() error                     { return nil }
func (f *fuzzConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (f *fuzzConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (f *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (f *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

func FuzzReadRequest(f *testing.F) {
	f.Add([]byte{0x05, 0x01, 0x00, 0x03, 0x0b, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm', 0x00, 0x50})
	f.Fuzz(func(t *testing.T, b []byte) {
		s := NewServer(proxy.NewRotator(proxy.RotationSequential, false, 1), false, 10, 5, false, true)
		c := &fuzzConn{Reader: bytes.NewReader(b)}
		_, _, _ = s.readRequest(c)
	})
}

func FuzzNegotiate(f *testing.F) {
	f.Add([]byte{0x05, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		s := NewServer(proxy.NewRotator(proxy.RotationSequential, false, 1), false, 10, 5, false, true)
		c := &fuzzConn{Reader: bytes.NewReader(b)}
		_ = s.negotiate(c)
	})
}

func FuzzHeaderLineReader(f *testing.F) {
	f.Add([]byte("HTTP/1.1 200 OK\r\n\r\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		r := &headerLineReader{br: bufio.NewReader(bytes.NewReader(b)), remaining: 32 * 1024}
		for {
			_, err := r.readLine()
			if err != nil {
				return
			}
		}
	})
}
