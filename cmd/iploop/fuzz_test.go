package main

import "testing"

func FuzzRedactProxyForLog(f *testing.F) {
	f.Add("http://user:pass@host:8080")
	f.Add("not a url")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		_ = redactProxyForLog(s)
	})
}

func FuzzIsXrayLink(f *testing.F) {
	f.Add("vless://uuid@host:443")
	f.Add("http://host:80")
	f.Fuzz(func(t *testing.T, s string) {
		_ = isXrayLink(s)
	})
}

func FuzzClassify(f *testing.F) {
	f.Add("socks5://127.0.0.1:1080")
	f.Add("vless://uuid@host:443?security=tls")
	f.Add("# comment")
	f.Fuzz(func(t *testing.T, s string) {
		_, _, _ = classify(s)
	})
}
