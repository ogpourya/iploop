package xray

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
)

type XrayOutbound struct {
	Protocol       string         `json:"protocol"`
	Tag            string         `json:"tag,omitempty"`
	Settings       map[string]any `json:"settings"`
	StreamSettings map[string]any `json:"streamSettings,omitempty"`
}

// hasPrefixFold reports whether s starts with prefix, case-insensitively
// (share links in the wild carry uppercase schemes like VLESS://).
func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// subSettings returns stream[key] as a settings map. buildStream creates
// exactly the keys each network/security combination needs, so the
// assertion cannot fail for streams built here.
func subSettings(stream map[string]any, key string) map[string]any {
	return stream[key].(map[string]any)
}

func ParseLink(link string) (*XrayOutbound, error) {
	link = strings.TrimSpace(link)
	switch {
	case hasPrefixFold(link, "vmess://"):
		return parseVmess(link)
	case hasPrefixFold(link, "vless://"):
		return parseVless(link)
	case hasPrefixFold(link, "trojan://"):
		return parseTrojan(link)
	case hasPrefixFold(link, "ss://"):
		return parseShadowsocks(link)
	case hasPrefixFold(link, "hysteria2://"), hasPrefixFold(link, "hy2://"):
		return parseHysteria2(link)
	case hasPrefixFold(link, "wireguard://"), hasPrefixFold(link, "wg://"):
		return parseWireguard(link)
	default:
		return nil, fmt.Errorf("unsupported link scheme")
	}
}

func parseVmess(link string) (*XrayOutbound, error) {
	b64 := link[len("vmess://"):]
	raw, err := base64DecodeFlexible(b64)
	if err != nil {
		return nil, fmt.Errorf("vmess decode: %w", err)
	}
	var j map[string]any
	if err := json.Unmarshal([]byte(raw), &j); err != nil {
		return nil, fmt.Errorf("vmess json: %w", err)
	}

	network := getString(j, "net", "tcp")
	security := "none"
	if tls, _ := j["tls"].(string); tls == "tls" {
		security = "tls"
	}
	stream := buildStream(network, security)

	params := url.Values{}
	switch network {
	case "ws":
		params.Set("host", getString(j, "host", ""))
		params.Set("path", getString(j, "path", "/"))
	case "grpc":
		params.Set("serviceName", getString(j, "path", ""))
		params.Set("authority", getString(j, "authority", ""))
		if getString(j, "type", "") == "multi" {
			params.Set("mode", "multi")
		}
	case "httpupgrade":
		params.Set("host", getString(j, "host", ""))
		params.Set("path", getString(j, "path", "/"))
	case "xhttp":
		// Values are copied raw (numbers stay numbers); applyTransport's
		// string params would mangle JSON numbers, so xhttp stays manual.
		xh := subSettings(stream, "xhttpSettings")
		xh["host"] = getString(j, "host", "")
		xh["path"] = getString(j, "path", "/")
		if m := getString(j, "mode", ""); m != "" {
			xh["mode"] = m
		}
		for _, k := range []string{"xPaddingBytes", "scMaxEachPostBytes", "scMinPostsIntervalMs"} {
			if v, ok := j[k]; ok {
				xh[k] = v
			}
		}
	case "tcp":
		if getString(j, "type", "") == "http" {
			params.Set("headerType", "http")
			params.Set("host", getString(j, "host", ""))
			params.Set("path", getString(j, "path", "/"))
		}
	}
	if network != "xhttp" {
		applyTransport(stream, params)
	}
	if security == "tls" {
		tlsParams := url.Values{}
		tlsParams.Set("sni", getString(j, "sni", ""))
		tlsParams.Set("fp", getString(j, "fp", ""))
		if alpn := getString(j, "alpn", ""); alpn != "" {
			tlsParams.Set("alpn", alpn)
		}
		for _, k := range []string{"pcs", "vcn"} {
			if v := getString(j, k, ""); v != "" {
				tlsParams.Set(k, v)
			}
		}
		for _, k := range []string{"insecure", "allowInsecure"} {
			if v, ok := j[k]; ok {
				switch x := v.(type) {
				case bool:
					if x {
						tlsParams.Set(k, "1")
					} else {
						tlsParams.Set(k, "0")
					}
				case string:
					tlsParams.Set(k, x)
				case float64:
					if x != 0 {
						tlsParams.Set(k, "1")
					} else {
						tlsParams.Set(k, "0")
					}
				}
			}
		}
		if err := rejectInsecureTLS(tlsParams, "pcs", "vcn"); err != nil {
			return nil, err
		}
		applySecurity(stream, tlsParams)
	}

	port := num(j["port"])
	addr := getString(j, "add", "")
	if addr == "" {
		return nil, fmt.Errorf("vmess missing address")
	}
	if len(addr) > 253 {
		return nil, fmt.Errorf("vmess address too long")
	}
	id := getString(j, "id", "")
	if id == "" {
		return nil, fmt.Errorf("vmess missing id")
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("vmess invalid port %d", port)
	}
	ob := &XrayOutbound{
		Protocol: "vmess",
		Tag:      getString(j, "ps", ""),
		Settings: map[string]any{
			"vnext": []any{
				map[string]any{
					"address": addr,
					"port":    port,
					"users": []any{
						map[string]any{
							"id":       id,
							"security": getString(j, "scy", "auto"),
						},
					},
				},
			},
		},
		StreamSettings: stream,
	}
	return ob, nil
}

// parseURLLink is url.Parse with the error sanitized: *url.Error echoes
// the full link, credentials included, into logs.
func parseURLLink(link string) (*url.URL, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("invalid URL")
	}
	return u, nil
}

// userSecret returns the full userinfo for single-secret protocols
// (Trojan password, Hysteria auth), preserving a raw colon when present.
func userSecret(u *url.URL) string {
	if u.User == nil {
		return ""
	}
	secret := u.User.Username()
	if pw, ok := u.User.Password(); ok {
		return secret + ":" + pw
	}
	return secret
}

// parseStreamURL parses a scheme://user@host[:port] share link and returns
// its parts. The default port is 443 for the URL-style protocols.
func parseStreamURL(link, scheme string) (*url.URL, string, int, url.Values, error) {
	u, err := parseURLLink(link)
	if err != nil {
		return nil, "", 0, nil, err
	}
	if u.Scheme != scheme {
		return nil, "", 0, nil, fmt.Errorf("not %s", scheme)
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, "", 0, nil, fmt.Errorf("missing credentials in %s link", scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, "", 0, nil, fmt.Errorf("missing host in %s link", scheme)
	}
	if len(host) > 253 {
		return nil, "", 0, nil, fmt.Errorf("hostname too long")
	}
	port, err := urlPort(u.Port(), 443)
	if err != nil {
		return nil, "", 0, nil, err
	}
	return u, host, port, u.Query(), nil
}

func parseVless(link string) (*XrayOutbound, error) {
	u, host, port, params, err := parseStreamURL(link, "vless")
	if err != nil {
		return nil, err
	}
	id := u.User.Username()
	network := params.Get("type")
	if network == "" {
		network = "tcp"
	}
	security := params.Get("security")
	if security == "" {
		security = "none"
	}
	if security == "tls" {
		if err := rejectInsecureTLS(params, "pcs", "vcn", "verifyPeerCertByName"); err != nil {
			return nil, err
		}
	}
	stream := buildStream(network, security)
	applyTransport(stream, params)
	applySecurity(stream, params)
	if err := applyFinalMask(stream, params); err != nil {
		return nil, err
	}

	ob := &XrayOutbound{
		Protocol: "vless",
		Tag:      decodeHash(u.Fragment),
		Settings: map[string]any{
			"address":    host,
			"port":       port,
			"id":         id,
			"flow":       params.Get("flow"),
			"encryption": firstNonEmpty(params.Get("encryption"), "none"),
		},
		StreamSettings: stream,
	}
	return ob, nil
}

func parseTrojan(link string) (*XrayOutbound, error) {
	u, host, port, params, err := parseStreamURL(link, "trojan")
	if err != nil {
		return nil, err
	}
	pw := userSecret(u)
	network := params.Get("type")
	if network == "" {
		network = "tcp"
	}
	security := params.Get("security")
	if security == "" {
		security = "tls"
	}
	if security == "tls" {
		if err := rejectInsecureTLS(params, "pcs", "vcn", "verifyPeerCertByName"); err != nil {
			return nil, err
		}
	}
	stream := buildStream(network, security)
	applyTransport(stream, params)
	applySecurity(stream, params)
	if err := applyFinalMask(stream, params); err != nil {
		return nil, err
	}

	ob := &XrayOutbound{
		Protocol: "trojan",
		Tag:      decodeHash(u.Fragment),
		Settings: map[string]any{
			"servers": []any{
				map[string]any{"address": host, "port": port, "password": pw},
			},
		},
		StreamSettings: stream,
	}
	return ob, nil
}

func parseShadowsocks(link string) (*XrayOutbound, error) {
	remark := ""
	if i := strings.Index(link, "#"); i >= 0 {
		remark, _ = url.PathUnescape(link[i+1:])
		link = link[:i]
	}
	core := link[len("ss://"):]

	var userInfo, hp string
	if at := strings.Index(core, "@"); at >= 0 {
		// SIP002: userinfo is base64(method:password), or plain method:password.
		rawUI := core[:at]
		if dec, err := url.PathUnescape(rawUI); err == nil {
			rawUI = dec
		}
		ui, err := base64DecodeFlexible(rawUI)
		if err != nil {
			ui = rawUI
		}
		userInfo, hp = ui, core[at+1:]
	} else {
		dec, err := base64DecodeFlexible(core)
		if err != nil {
			return nil, err
		}
		at := strings.Index(dec, "@")
		if at < 0 {
			return nil, fmt.Errorf("bad legacy ss")
		}
		userInfo, hp = dec[:at], dec[at+1:]
	}

	if i := strings.IndexAny(hp, "/?"); i >= 0 {
		rest := hp[i:]
		hp = hp[:i]
		if q := strings.IndexByte(rest, '?'); q >= 0 {
			vals, _ := url.ParseQuery(rest[q+1:])
			if vals.Get("plugin") != "" {
				return nil, fmt.Errorf("ss plugin is not supported")
			}
		}
	}

	colon := strings.LastIndex(hp, ":")
	if colon < 0 {
		return nil, fmt.Errorf("bad ss host:port")
	}
	host := hp[:colon]
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if host == "" {
		return nil, fmt.Errorf("ss missing host")
	}
	if len(host) > 253 {
		return nil, fmt.Errorf("ss host too long")
	}
	port, err := urlPort(hp[colon+1:], 8388)
	if err != nil {
		return nil, err
	}
	// Explicit bad ports like ":abc" error above; an empty port gets 8388.
	method, pass := splitMethodPass(userInfo)
	if method == "" || pass == "" {
		return nil, fmt.Errorf("ss missing method or password")
	}
	return &XrayOutbound{
		Protocol: "shadowsocks",
		Tag:      remark,
		Settings: map[string]any{
			"servers": []any{
				map[string]any{"address": host, "port": port, "password": pass, "method": method},
			},
		},
	}, nil
}

func parseHysteria2(link string) (*XrayOutbound, error) {
	u, err := parseURLLink(link)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "hysteria2" && u.Scheme != "hy2" {
		return nil, fmt.Errorf("not hysteria2")
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, fmt.Errorf("missing auth in hysteria2 link")
	}
	auth := userSecret(u)
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("missing host in hysteria2 link")
	}
	if len(host) > 253 {
		return nil, fmt.Errorf("hostname too long")
	}
	port, err := urlPort(u.Port(), 443)
	if err != nil {
		return nil, err
	}
	params := u.Query()
	if err := rejectInsecureTLS(params, "pinSHA256", "pcs", "vcn", "verifyPeerCertByName"); err != nil {
		return nil, err
	}

	stream := map[string]any{
		"network":  "hysteria",
		"security": "tls",
		"hysteriaSettings": map[string]any{
			"version":        2,
			"auth":           auth,
			"udpIdleTimeout": 60,
		},
		"tlsSettings": map[string]any{
			"serverName":           params.Get("sni"),
			"alpn":                 splitCommaOrDefault(params.Get("alpn"), []string{"h3"}),
			"fingerprint":          params.Get("fp"),
			"echConfigList":        params.Get("ech"),
			"verifyPeerCertByName": firstNonEmpty(params.Get("vcn"), params.Get("verifyPeerCertByName")),
			"pinnedPeerCertSha256": firstParam(params, "pinSHA256", "pcs"),
		},
	}
	if err := applyFinalMask(stream, params); err != nil {
		return nil, err
	}

	ob := &XrayOutbound{
		Protocol:       "hysteria",
		Tag:            decodeHash(u.Fragment),
		Settings:       map[string]any{"address": host, "port": port, "version": 2},
		StreamSettings: stream,
	}
	return ob, nil
}

func parseWireguard(link string) (*XrayOutbound, error) {
	u, err := parseURLLink(link)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "wireguard" && u.Scheme != "wg" {
		return nil, fmt.Errorf("not wireguard")
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, fmt.Errorf("missing secret key in wireguard link")
	}
	secret := u.User.Username()
	params := parseQueryPreservePlus(u.RawQuery)
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("missing host in wireguard link")
	}
	if len(host) > 253 {
		return nil, fmt.Errorf("hostname too long")
	}
	port, err := urlPort(u.Port(), 51820)
	if err != nil {
		return nil, err
	}
	endpoint := net.JoinHostPort(host, strconv.Itoa(port))

	addrRaw := firstParam(params, "address", "ip")
	allowedRaw := firstParam(params, "allowedips", "allowed_ips")
	addrs := splitComma(addrRaw)
	if len(addrs) == 0 {
		addrs = []string{"0.0.0.0/0", "::/0"}
	}
	allowed := splitComma(allowedRaw)
	if len(allowed) == 0 {
		allowed = []string{"0.0.0.0/0", "::/0"}
	}

	publicKey := firstParam(params, "publickey", "publicKey", "public_key", "peerPublicKey")
	if publicKey == "" {
		return nil, fmt.Errorf("wireguard missing public key")
	}
	peer := map[string]any{
		"publicKey":  publicKey,
		"endpoint":   endpoint,
		"allowedIPs": allowed,
	}
	if psk := firstParam(params, "presharedkey", "preshared_key", "pre-shared-key", "psk"); psk != "" {
		peer["preSharedKey"] = psk
	}
	if ka := firstParam(params, "keepalive", "persistentkeepalive", "persistent_keepalive"); ka != "" {
		if n, err := strconv.Atoi(ka); err == nil {
			peer["keepAlive"] = n
		}
	}

	settings := map[string]any{
		"secretKey": secret,
		"address":   addrs,
		"peers":     []any{peer},
	}
	if mtu := params.Get("mtu"); mtu != "" {
		if n, err := strconv.Atoi(mtu); err == nil {
			settings["mtu"] = n
		}
	}
	if res := params.Get("reserved"); res != "" {
		parts := splitComma(res)
		var iv []int
		for _, p := range parts {
			if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
				iv = append(iv, n)
			}
		}
		if len(iv) > 0 {
			settings["reserved"] = iv
		}
	}

	ob := &XrayOutbound{
		Protocol: "wireguard",
		Tag:      decodeHash(u.Fragment),
		Settings: settings,
	}
	return ob, nil
}

func buildStream(network, security string) map[string]any {
	stream := map[string]any{"network": network, "security": security}
	switch network {
	case "tcp":
		stream["tcpSettings"] = map[string]any{"header": map[string]any{"type": "none"}}
	case "kcp":
		stream["kcpSettings"] = map[string]any{
			"mtu": 1350, "tti": 20, "uplinkCapacity": 5, "downlinkCapacity": 20,
			"cwndMultiplier": 1, "maxSendingWindow": 2097152,
		}
	case "ws":
		stream["wsSettings"] = map[string]any{"path": "/", "host": "", "headers": map[string]any{}, "heartbeatPeriod": 0}
	case "grpc":
		stream["grpcSettings"] = map[string]any{"serviceName": "", "authority": "", "multiMode": false}
	case "httpupgrade":
		stream["httpupgradeSettings"] = map[string]any{"path": "/", "host": "", "headers": map[string]any{}}
	case "xhttp":
		stream["xhttpSettings"] = map[string]any{
			"path": "/", "host": "", "mode": "auto", "headers": map[string]any{},
			"xPaddingBytes": "100-1000",
		}
	default:
		stream["tcpSettings"] = map[string]any{"header": map[string]any{"type": "none"}}
	}
	switch security {
	case "tls":
		stream["tlsSettings"] = map[string]any{
			"serverName": "", "alpn": []any{}, "fingerprint": "",
			"echConfigList": "", "verifyPeerCertByName": "", "pinnedPeerCertSha256": "",
		}
	case "reality":
		stream["realitySettings"] = map[string]any{
			"publicKey": "", "fingerprint": "chrome", "serverName": "",
			"shortId": "", "spiderX": "", "mldsa65Verify": "",
		}
	}
	return stream
}

func setWS(stream map[string]any, host, path string) {
	ws := subSettings(stream, "wsSettings")
	ws["host"] = host
	ws["path"] = path
}

func setHTTPUpgrade(stream map[string]any, host, path string) {
	h := subSettings(stream, "httpupgradeSettings")
	h["host"] = host
	h["path"] = path
}

func applyTransport(stream map[string]any, p url.Values) {
	net := stream["network"].(string)
	host := p.Get("host")
	path := firstNonEmpty(p.Get("path"), "/")
	switch net {
	case "ws":
		setWS(stream, host, path)
	case "grpc":
		gs := subSettings(stream, "grpcSettings")
		gs["serviceName"] = firstNonEmpty(p.Get("serviceName"), p.Get("path"))
		gs["authority"] = p.Get("authority")
		gs["multiMode"] = p.Get("mode") == "multi"
	case "httpupgrade":
		setHTTPUpgrade(stream, host, path)
	case "xhttp":
		xh := subSettings(stream, "xhttpSettings")
		xh["host"] = host
		xh["path"] = path
		if m := p.Get("mode"); m != "" {
			xh["mode"] = m
		}
		for _, k := range []string{"xPaddingBytes", "scMaxEachPostBytes", "scMinPostsIntervalMs", "uplinkChunkSize"} {
			if v := p.Get(k); v != "" {
				xh[k] = v
			}
		}
	case "tcp":
		if p.Get("headerType") == "http" || p.Get("type") == "http" {
			stream["tcpSettings"] = map[string]any{
				"header": map[string]any{
					"type": "http",
					"request": map[string]any{
						"version": "1.1",
						"method":  "GET",
						"path":    splitComma(path),
						"headers": map[string]any{"Host": splitComma(host)},
					},
				},
			}
		}
	}
}

func applySecurity(stream map[string]any, p url.Values) {
	sec := stream["security"].(string)
	switch sec {
	case "tls":
		tls := subSettings(stream, "tlsSettings")
		tls["serverName"] = p.Get("sni")
		tls["fingerprint"] = p.Get("fp")
		if alpn := p.Get("alpn"); alpn != "" {
			tls["alpn"] = splitComma(alpn)
		}
		tls["echConfigList"] = p.Get("ech")
		tls["verifyPeerCertByName"] = firstNonEmpty(p.Get("vcn"), p.Get("verifyPeerCertByName"))
		tls["pinnedPeerCertSha256"] = p.Get("pcs")
	case "reality":
		re := subSettings(stream, "realitySettings")
		re["serverName"] = p.Get("sni")
		re["fingerprint"] = firstNonEmpty(p.Get("fp"), "chrome")
		re["publicKey"] = p.Get("pbk")
		re["shortId"] = p.Get("sid")
		re["spiderX"] = p.Get("spx")
		re["mldsa65Verify"] = p.Get("pqv")
	}
}

func rejectInsecureTLS(p url.Values, pinKeys ...string) error {
	wants := false
	for _, k := range []string{"insecure", "allowInsecure"} {
		for _, raw := range p[k] {
			switch strings.ToLower(strings.TrimSpace(raw)) {
			case "1", "true":
				wants = true
			}
		}
	}
	if !wants {
		return nil
	}
	for _, k := range pinKeys {
		if p.Get(k) != "" {
			return nil
		}
	}
	return fmt.Errorf("insecure TLS is not supported by xray v26; use a certificate pin instead")
}

func applyFinalMask(stream map[string]any, p url.Values) error {
	if fm := p.Get("fm"); fm != "" {
		var parsed any
		if err := json.Unmarshal([]byte(fm), &parsed); err != nil {
			return fmt.Errorf("invalid finalmask JSON: %v", err)
		}
		stream["finalmask"] = parsed
	}
	return nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// parseQueryPreservePlus keeps literal '+' characters, which are valid in
// WireGuard base64 keys and are common in share links. Standard query parsing
// would turn them into spaces.
func parseQueryPreservePlus(raw string) url.Values {
	vals := url.Values{}
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if dv, err := url.PathUnescape(v); err == nil {
			v = dv
		}
		vals.Add(k, v)
	}
	return vals
}

func firstParam(p url.Values, keys ...string) string {
	for _, k := range keys {
		if v := p.Get(k); v != "" {
			return v
		}
	}
	return ""
}

func decodeHash(h string) string {
	return h
}

// urlPort parses an explicit URL port (range-checked) or returns the default.
func urlPort(p string, def int) (int, error) {
	if p == "" {
		return def, nil
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", p)
	}
	return n, nil
}

func num(v any) int {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || x != math.Trunc(x) {
			return 0
		}
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(x)
		return n
	}
	return 0
}

func getString(m map[string]any, key, def string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return def
}

func splitComma(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func splitCommaOrDefault(s string, def []string) []string {
	if s == "" {
		return def
	}
	return splitComma(s)
}

func splitMethodPass(userInfo string) (string, string) {
	colon := strings.Index(userInfo, ":")
	if colon < 0 {
		return "2022-blake3-aes-128-gcm", userInfo
	}
	return userInfo[:colon], userInfo[colon+1:]
}

func padBase64(s string) string {
	for len(s)%4 != 0 {
		s += "="
	}
	return s
}

func base64DecodeFlexible(s string) (string, error) {
	s = padBase64(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return string(b), nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return string(b), nil
	}
	return "", fmt.Errorf("base64 decode failed")
}
