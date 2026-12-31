package xray

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseShadowsocksPlainUserinfo(t *testing.T) {
	ob, err := ParseLink("ss://aes-256-gcm:pw123@example.com:8388#my-ss")
	if err != nil {
		t.Fatal(err)
	}
	srv := ob.Settings["servers"].([]any)[0].(map[string]any)
	if srv["method"] != "aes-256-gcm" || srv["password"] != "pw123" || srv["port"] != 8388 {
		t.Fatalf("servers = %v", srv)
	}
	if ob.Tag != "my-ss" {
		t.Fatalf("tag = %q", ob.Tag)
	}
}

func TestParseShadowsocksLegacy(t *testing.T) {
	inner := base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:legacypw@example.com:443"))
	ob, err := ParseLink("ss://" + inner + "#legacy")
	if err != nil {
		t.Fatal(err)
	}
	srv := ob.Settings["servers"].([]any)[0].(map[string]any)
	if srv["method"] != "aes-128-gcm" || srv["password"] != "legacypw" || srv["address"] != "example.com" {
		t.Fatalf("servers = %v", srv)
	}
}

func TestParseLinkErrors(t *testing.T) {
	bad := []string{
		"https://example.com",
		"vless://uuid@host:abc?security=tls#x",        // non-numeric port
		"vless://uuid@:443?security=tls#x",            // empty host
		"vless://host:443?security=tls#x",             // missing id
		"trojan://host:443#x",                         // missing password
		"ss://YWVzLTI1Ni1nY206cHc=@example.com:abc#x", // bad ss port
		"ss://YWVzLTI1Ni1nY206cHc=@:8388#x",           // empty ss host
		"vmess://e30=",                                // {} -> no add/port
		"hysteria2://pw@host:99999#x",                 // port out of range
		"wireguard://host:51820#x",                    // missing secret key
		"vless://@host:443?security=none#x",           // empty id
		"trojan://@host:443#x",                        // empty password
		"hysteria2://@host:443#x",                     // empty auth
		"wg://@host:51820?publickey=PUB#x",            // empty secret
	}
	for _, link := range bad {
		if _, err := ParseLink(link); err == nil {
			t.Fatalf("ParseLink(%q): want error", link)
		}
	}
}

func TestParseVlessRealityAndGRPC(t *testing.T) {
	ob, err := ParseLink("vless://uuid@host:443?encryption=none&security=reality&type=grpc&pbk=PUBKEY&sid=ab12&sni=www.example.com&serviceName=svc&mode=multi#r")
	if err != nil {
		t.Fatal(err)
	}
	re := ob.StreamSettings["realitySettings"].(map[string]any)
	if re["publicKey"] != "PUBKEY" || re["shortId"] != "ab12" || re["serverName"] != "www.example.com" {
		t.Fatalf("reality = %v", re)
	}
	gs := ob.StreamSettings["grpcSettings"].(map[string]any)
	if gs["serviceName"] != "svc" || gs["multiMode"] != true {
		t.Fatalf("grpc = %v", gs)
	}
}

func TestParseHysteria2(t *testing.T) {
	ob, err := ParseLink("hysteria2://secret@host:8443?sni=cdn.example.com&alpn=h3,h2#hy")
	if err != nil {
		t.Fatal(err)
	}
	if ob.Protocol != "hysteria" {
		t.Fatalf("protocol = %q", ob.Protocol)
	}
	hs := ob.StreamSettings["hysteriaSettings"].(map[string]any)
	if hs["auth"] != "secret" {
		t.Fatalf("hysteriaSettings = %v", hs)
	}
	tls := ob.StreamSettings["tlsSettings"].(map[string]any)
	if tls["serverName"] != "cdn.example.com" {
		t.Fatalf("tls = %v", tls)
	}
	if ob.Settings["port"] != 8443 {
		t.Fatalf("port = %v", ob.Settings["port"])
	}
}

func TestParseWireguard(t *testing.T) {
	ob, err := ParseLink("wg://SECRETKEY@[::1]:51820?publickey=PUB&presharedkey=PSK&mtu=1280&address=10.0.0.2/32#wg1")
	if err != nil {
		t.Fatal(err)
	}
	peer := ob.Settings["peers"].([]any)[0].(map[string]any)
	if peer["endpoint"] != "[::1]:51820" {
		t.Fatalf("endpoint = %v, want [::1]:51820", peer["endpoint"])
	}
	if peer["publicKey"] != "PUB" || peer["preSharedKey"] != "PSK" {
		t.Fatalf("peer = %v", peer)
	}
	if ob.Settings["mtu"] != 1280 {
		t.Fatalf("mtu = %v", ob.Settings["mtu"])
	}
}

func TestParseVmessGRPCAndXHTTP(t *testing.T) {
	enc := base64.StdEncoding.EncodeToString([]byte(
		`{"add":"h.example.com","port":443,"id":"uuid","net":"grpc","path":"mysvc","tls":"tls","sni":"sni.example.com","authority":"auth.example.com","type":"multi","ps":"g"}`))
	ob, err := ParseLink("vmess://" + enc)
	if err != nil {
		t.Fatal(err)
	}
	gs := ob.StreamSettings["grpcSettings"].(map[string]any)
	if gs["serviceName"] != "mysvc" || gs["authority"] != "auth.example.com" || gs["multiMode"] != true {
		t.Fatalf("grpc = %v", gs)
	}
	enc2 := base64.StdEncoding.EncodeToString([]byte(
		`{"add":"h.example.com","port":443,"id":"uuid","net":"xhttp","path":"/xh","host":"xh.example.com","mode":"stream-one","tls":"tls","ps":"x"}`))
	ob2, err := ParseLink("vmess://" + enc2)
	if err != nil {
		t.Fatal(err)
	}
	xh := ob2.StreamSettings["xhttpSettings"].(map[string]any)
	if xh["path"] != "/xh" || xh["mode"] != "stream-one" {
		t.Fatalf("xhttp = %v", xh)
	}
}

func TestParseUppercaseScheme(t *testing.T) {
	ob, err := ParseLink("TROJAN://pw@host:443?security=tls#x")
	if err != nil {
		t.Fatalf("uppercase trojan: %v", err)
	}
	if ob.Protocol != "trojan" {
		t.Fatalf("protocol = %q", ob.Protocol)
	}
	ob, err = ParseLink("HyStErIa2://pw@host:443#x")
	if err != nil {
		t.Fatalf("mixed-case hysteria2: %v", err)
	}
	if ob.Protocol != "hysteria" {
		t.Fatalf("protocol = %q", ob.Protocol)
	}
}

func TestParseDefaults(t *testing.T) {
	ob, err := ParseLink("vless://uuid@host?security=none#x")
	if err != nil {
		t.Fatal(err)
	}
	if ob.Settings["port"] != 443 {
		t.Fatalf("default vless port = %v, want 443", ob.Settings["port"])
	}
	ob, err = ParseLink("trojan://pw@host#x")
	if err != nil {
		t.Fatal(err)
	}
	if ob.StreamSettings["security"] != "tls" {
		t.Fatalf("trojan default security = %v, want tls", ob.StreamSettings["security"])
	}
}

func TestParseLinkErrorsHideCredentials(t *testing.T) {
	cases := []struct{ link, secret string }{
		{"vless://11111111-2222-3333-4444-555555555555@ho%zzst:443?security=none", "11111111-2222-3333-4444-555555555555"},
		{"trojan://s3cr3tpass@ho%zzst:443", "s3cr3tpass"},
		{"hysteria2://s3cr3tpass@ho%zzst:443", "s3cr3tpass"},
		{"wireguard://s3cr3tKey@ho%zzst:51820?publickey=abc", "s3cr3tKey"},
	}
	for _, c := range cases {
		_, err := ParseLink(c.link)
		if err == nil {
			t.Fatalf("%s: want error", c.link[:12])
		}
		if strings.Contains(err.Error(), c.secret) {
			t.Fatalf("%s: error leaks credential: %q", c.link[:12], err)
		}
	}
}

func TestParseVlessInsecureFalseDropsRemovedKeys(t *testing.T) {
	ob, err := ParseLink("vless://uuid@host:443?security=tls&type=tcp&insecure=0&allowInsecure=false#test")
	if err != nil {
		t.Fatal(err)
	}
	tls := ob.StreamSettings["tlsSettings"].(map[string]any)
	if _, ok := tls["insecure"]; ok {
		t.Fatal("insecure key must not be emitted")
	}
	if _, ok := tls["allowInsecure"]; ok {
		t.Fatal("allowInsecure key must not be emitted")
	}
}

func TestParseHysteria2InsecureRejected(t *testing.T) {
	if _, err := ParseLink("hysteria2://pw@host:443?insecure=1#x"); err == nil {
		t.Fatal("hysteria2 insecure=1: want error")
	}
}

func TestParseWireguardPreservesPlus(t *testing.T) {
	ob, err := ParseLink("wg://abc+def@127.0.0.1:51820?publickey=PUB#node+1")
	if err != nil {
		t.Fatal(err)
	}
	if ob.Settings["secretKey"] != "abc+def" {
		t.Fatalf("secretKey = %q, want abc+def", ob.Settings["secretKey"])
	}
	if ob.Tag != "node+1" {
		t.Fatalf("tag = %q, want node+1", ob.Tag)
	}
}

func TestParseVmessRejectsFractionalPort(t *testing.T) {
	raw := `{"add":"h.example.com","port":443.9,"id":"uuid","net":"tcp"}`
	enc := base64.StdEncoding.EncodeToString([]byte(raw))
	if _, err := ParseLink("vmess://" + enc); err == nil {
		t.Fatal("vmess fractional port: want error")
	}
}

func TestParseVmessNumericInsecureRejected(t *testing.T) {
	raw := `{"add":"h.example.com","port":443,"id":"uuid","net":"tcp","tls":"tls","insecure":1,"ps":"n"}`
	enc := base64.StdEncoding.EncodeToString([]byte(raw))
	if _, err := ParseLink("vmess://" + enc); err == nil {
		t.Fatal("vmess numeric insecure=1: want error")
	}
}

func TestParsePasswordsWithRawColon(t *testing.T) {
	ob, err := ParseLink("trojan://user:pass@example.com:443#x")
	if err != nil {
		t.Fatal(err)
	}
	srv := ob.Settings["servers"].([]any)[0].(map[string]any)
	if srv["password"] != "user:pass" {
		t.Fatalf("trojan password = %q, want user:pass", srv["password"])
	}
	ob, err = ParseLink("hysteria2://user:pass@example.com:443#x")
	if err != nil {
		t.Fatal(err)
	}
	hs := ob.StreamSettings["hysteriaSettings"].(map[string]any)
	if hs["auth"] != "user:pass" {
		t.Fatalf("hysteria auth = %q, want user:pass", hs["auth"])
	}
}

func TestParseTLSVerifyPeerCertByName(t *testing.T) {
	ob, err := ParseLink("vless://uuid@host:443?security=tls&vcn=verify.example.com#x")
	if err != nil {
		t.Fatal(err)
	}
	tls := ob.StreamSettings["tlsSettings"].(map[string]any)
	if tls["verifyPeerCertByName"] != "verify.example.com" {
		t.Fatalf("vless verifyPeerCertByName = %v", tls["verifyPeerCertByName"])
	}
	if _, err := ParseLink("vless://uuid@host:443?security=tls&insecure=1&vcn=verify.example.com#x"); err != nil {
		t.Fatalf("insecure with vcn should be supported: %v", err)
	}
	ob, err = ParseLink("hysteria2://pw@host:443?vcn=verify.example.com#x")
	if err != nil {
		t.Fatal(err)
	}
	tls = ob.StreamSettings["tlsSettings"].(map[string]any)
	if tls["verifyPeerCertByName"] != "verify.example.com" {
		t.Fatalf("hysteria2 verifyPeerCertByName = %v", tls["verifyPeerCertByName"])
	}
}

func TestParseRejectsInvalidFinalMaskJSON(t *testing.T) {
	link := "vless://uuid@host:443?security=none&fm=%7Bbad#x"
	if _, err := ParseLink(link); err == nil {
		t.Fatal("invalid fm JSON: want error (do not silently drop finalmask)")
	}
}

func TestParseWireguardPreservesPlusInQuery(t *testing.T) {
	ob, err := ParseLink("wg://SECRET@127.0.0.1:51820?publickey=abc+def&presharedkey=p+q#x")
	if err != nil {
		t.Fatal(err)
	}
	peer := ob.Settings["peers"].([]any)[0].(map[string]any)
	if peer["publicKey"] != "abc+def" {
		t.Fatalf("publicKey = %q, want abc+def", peer["publicKey"])
	}
	if peer["preSharedKey"] != "p+q" {
		t.Fatalf("preSharedKey = %q, want p+q", peer["preSharedKey"])
	}
}

func TestParseWireguardDefaultsAndRequiredKey(t *testing.T) {
	ob, err := ParseLink("wg://SECRET@127.0.0.1?publickey=PUB#x")
	if err != nil {
		t.Fatal(err)
	}
	peer := ob.Settings["peers"].([]any)[0].(map[string]any)
	if peer["endpoint"] != "127.0.0.1:51820" {
		t.Fatalf("endpoint = %v, want default wireguard port 51820", peer["endpoint"])
	}
	if _, err := ParseLink("wg://SECRET@127.0.0.1:51820?address=10.0.0.2/32#x"); err == nil {
		t.Fatal("wireguard without publickey: want error")
	}
}

func TestParseShadowsocksRejectsEmptyCredentials(t *testing.T) {
	methodOnly := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:"))
	for _, link := range []string{
		"ss://@example.com:8388#x",
		"ss://" + methodOnly + "@example.com:8388#x",
	} {
		if _, err := ParseLink(link); err == nil {
			t.Fatalf("ParseLink(%q): want empty-credential error", link)
		}
	}
}

func TestParseShadowsocksSIP002Forms(t *testing.T) {
	ui := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:pw"))
	ob, err := ParseLink("ss://" + ui + "@example.com:8388/#x")
	if err != nil {
		t.Fatalf("trailing slash: %v", err)
	}
	srv := ob.Settings["servers"].([]any)[0].(map[string]any)
	if srv["address"] != "example.com" || srv["port"] != 8388 {
		t.Fatalf("servers = %v", srv)
	}
	if ob.Tag != "x" {
		t.Fatalf("tag = %q", ob.Tag)
	}

	if _, err := ParseLink("ss://" + ui + "@example.com:8388/?plugin=obfs-local#x"); err == nil {
		t.Fatal("ss plugin: want clear unsupported error")
	}

	ob, err = ParseLink("ss://" + ui + "@[::1]:8388/?foo=bar#x")
	if err != nil {
		t.Fatalf("ipv6: %v", err)
	}
	srv = ob.Settings["servers"].([]any)[0].(map[string]any)
	if srv["address"] != "::1" || srv["port"] != 8388 {
		t.Fatalf("ipv6 servers = %v", srv)
	}
}

func TestParseVmessURLSafePaddedBase64(t *testing.T) {
	raw := `{"add":"h.example.com","port":443,"id":"uuid","net":"tcp","tls":"tls","ps":"节点>>??"}`
	enc := base64.URLEncoding.EncodeToString([]byte(raw))
	if !strings.ContainsAny(enc, "-_") || !strings.HasSuffix(enc, "=") {
		t.Fatalf("test input is not URL-safe padded base64: %q", enc)
	}
	ob, err := ParseLink("vmess://" + enc)
	if err != nil {
		t.Fatalf("URL-safe padded vmess: %v", err)
	}
	if ob.Protocol != "vmess" {
		t.Fatalf("protocol = %q", ob.Protocol)
	}
}
