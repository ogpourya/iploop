package proxy

import "testing"

func FuzzNewProxy(f *testing.F) {
	f.Add("http://user:pass@host:8080")
	f.Add("socks5://[::1]:1080")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = NewProxy(s)
	})
}
