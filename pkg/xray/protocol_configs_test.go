package xray

import "testing"

func TestSampleProtocolConfigsPassXrayTest(t *testing.T) {
	bin := realXrayBin(t)
	links := map[string]string{
		"vless-tls-ws":  "vless://7221b5ec-dcd6-4564-aba0-90fe657c6608@91.199.43.205:443?encryption=none&security=tls&sni=ultra.539.qzz.io&fp=chrome&alpn=h2%2Chttp%2F1.1&type=ws&host=ultra.539.qzz.io&path=%2F27a342b5896d#vless",
		"vless-reality": "vless://uuid@host:443?encryption=none&security=reality&type=grpc&pbk=c-SbwjaOsTxvcIOD2bdNBBleJWoOPWOVZZJv7to7HVQ&sid=ab12&sni=www.example.com&serviceName=svc&mode=multi#r",
		"vmess-ws-tls":  "vmess://eyJhZGQiOiIxOTIuMTY4LjEuMSIsInBvcnQiOiI0NDMiLCJpZCI6IjcyMjFiNWVjLWRjZDYtNDU2NC1hYmEwLTkwZmU2NTdjNjYwOCIsIm5ldCI6IndzIiwidGxzIjoidGxzIiwiaG9zdCI6ImV4YW1wbGUuY29tIiwicGF0aCI6Ii92bWVzcyIsInBzIjoibXktdm1lc3MifQ==",
		"trojan-tls":    "trojan://password123@example.com:443?security=tls&type=tcp&sni=example.com#trojan",
		"shadowsocks":   "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@example.com:443#ss",
		"hysteria2":     "hysteria2://secret@host:8443?sni=cdn.example.com&alpn=h3,h2#hy",
		"wireguard":     "wg://AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=@[::1]:51820?publickey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=&presharedkey=AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=&mtu=1280&address=10.0.0.2/32#wg",
	}
	for name, link := range links {
		t.Run(name, func(t *testing.T) {
			ob, err := ParseLink(link)
			if err != nil {
				t.Fatalf("ParseLink: %v", err)
			}
			e := &entry{outbound: ob, port: 25000, tag: ob.Tag}
			if err := testConfigContext(t.Context(), bin, []*entry{e}); err != nil {
				t.Fatalf("xray -test rejected %s config: %v", name, err)
			}
		})
	}
}
