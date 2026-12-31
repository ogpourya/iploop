package xray

import "testing"

func FuzzParseLink(f *testing.F) {
	f.Add("vless://uuid@host:443?security=tls&type=tcp#t")
	f.Add("vmess://e30=")
	f.Add("ss://YWVzLTI1Ni1nY206cHc=@example.com:8388#x")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseLink(s)
	})
}
