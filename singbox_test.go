package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/EEvanescence/4Diana/internal/tester"
)

func TestBuildSingboxConfig(t *testing.T) {
	vmess := vmessLink(t, map[string]any{
		"v": "2", "ps": "Rose | VMESS | 1", "add": "vm.example.com", "port": "443",
		"id": "11111111-2222-3333-4444-555555555555", "aid": "0", "scy": "null",
		"net": "ws", "type": "none", "host": "cdn.example.com", "path": "/vm",
		"tls": "tls", "sni": "cdn.example.com",
	})
	vlessReality := "vless://11111111-2222-3333-4444-555555555555@vl.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBLICKEY123&sid=abcd&flow=xtls-rprx-vision&type=tcp#Rose%20%7C%20VLESS%20%7C%202"
	trojan := "trojan://pass123@tr.example.com:443?sni=tr.example.com&type=ws&host=tr.example.com&path=%2Ftr#Rose%20%7C%20TROJAN%20%7C%203"
	hy2 := "hysteria2://authpass@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=obfspass&insecure=1#Rose%20%7C%20HY2%20%7C%204"
	ss := "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@ss.example.com:8388#Rose%20%7C%20SS%20%7C%205"
	wg := "wireguard://cHJpdmF0ZWtleQ%3D%3D@wg.example.com:2408?publickey=cHVibGlja2V5&address=172.16.0.2%2F32#Rose%20%7C%20WARP%20%7C%206"
	cfVless := "vless://11111111-2222-3333-4444-555555555555@104.16.0.1:443?security=tls&sni=cf.example.com&type=ws&host=cf.example.com&path=%2F#Rose%20%7C%20VLESS%20%7C%207"
	xhttp := "vless://11111111-2222-3333-4444-555555555555@xh.example.com:443?security=tls&sni=xh.example.com&type=xhttp&path=%2Fx#Rose%20%7C%20VLESS%20%7C%208"

	named := []string{vmess, vlessReality, trojan, hy2, ss, wg, cfVless, xhttp}
	results := make([]tester.Result, len(named))
	for i, l := range named {
		results[i] = tester.Result{Link: l, DelayMs: 100 + i}
	}

	_, cfRange, err := net.ParseCIDR("104.16.0.0/13")
	if err != nil {
		t.Fatal(err)
	}
	cfg, stats := buildSingboxConfig(results, named, []*net.IPNet{cfRange})

	if stats.Included != 4 {
		t.Fatalf("Included = %d, want 4 (stats %+v)", stats.Included, stats)
	}
	if stats.SkippedProto != 2 {
		t.Errorf("SkippedProto = %d, want 2 (ss + wireguard)", stats.SkippedProto)
	}
	if stats.SkippedCF != 1 {
		t.Errorf("SkippedCF = %d, want 1", stats.SkippedCF)
	}
	if stats.SkippedConvert != 1 {
		t.Errorf("SkippedConvert = %d, want 1 (xhttp)", stats.SkippedConvert)
	}

	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	out := string(data)
	for _, want := range []string{
		`"type":"urltest"`,
		`"tag":"Rose Auto"`,
		`"final":"Rose Auto"`,
		`"type":"vmess"`,
		`"security":"auto"`,
		`"type":"vless"`,
		`"public_key":"PUBLICKEY123"`,
		`"short_id":"abcd"`,
		`"flow":"xtls-rprx-vision"`,
		`"fingerprint":"chrome"`,
		`"type":"trojan"`,
		`"password":"pass123"`,
		`"type":"hysteria2"`,
		`"type":"salamander"`,
		`"insecure":true`,
		`"type":"ws"`,
		`"path":"/vm"`,
		`"server_name":"cdn.example.com"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q", want)
		}
	}
	for _, unwanted := range []string{"ss.example.com", "wg.example.com", "104.16.0.1", "xh.example.com", `"type":"ss"`} {
		if strings.Contains(out, unwanted) {
			t.Errorf("output should not contain %q", unwanted)
		}
	}

	route, _ := cfg["route"].(map[string]any)
	if route["final"] != "Rose Auto" {
		t.Errorf("route.final = %v, want Rose Auto", route["final"])
	}
	rules, _ := route["rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("route.rules = %v, want only the hijack-dns rule", route["rules"])
	}
	rule, _ := rules[0].(map[string]any)
	if rule["action"] != "hijack-dns" {
		t.Errorf("route rule = %v, want hijack-dns only (no routing rules)", rule)
	}
	if route["default_domain_resolver"] != "direct-dns" {
		t.Errorf("default_domain_resolver = %v, want direct-dns", route["default_domain_resolver"])
	}

	inbounds, _ := cfg["inbounds"].([]any)
	hasTun := false
	for _, in := range inbounds {
		if m, _ := in.(map[string]any); m["type"] == "tun" && m["auto_route"] == true {
			hasTun = true
		}
	}
	if !hasTun {
		t.Error("config has no auto_route tun inbound (client stays in proxy mode)")
	}

	dns, _ := cfg["dns"].(map[string]any)
	if dns["final"] != "proxy-dns" {
		t.Errorf("dns.final = %v, want proxy-dns", dns["final"])
	}
}

func TestSingboxHy2PortsAndPin(t *testing.T) {
	pinHex := strings.Repeat("ab", 32)
	link := "hysteria2://auth@hy.example.com:443?sni=hy.example.com&mport=6881-6999&pinSHA256=" + pinHex + "&up=50&down=200#x"
	ob, err := singboxOutbound(link, "hy2")
	if err != nil {
		t.Fatal(err)
	}
	ports, _ := ob["server_ports"].([]string)
	if len(ports) != 1 || ports[0] != "6881:6999" {
		t.Errorf("server_ports = %v, want [6881:6999]", ob["server_ports"])
	}
	if _, hasPort := ob["server_port"]; hasPort {
		t.Error("server_port must be omitted when server_ports is set")
	}
	if ob["up_mbps"] != 50 || ob["down_mbps"] != 200 {
		t.Errorf("up/down = %v/%v, want 50/200", ob["up_mbps"], ob["down_mbps"])
	}
	tlsMap, _ := ob["tls"].(map[string]any)
	rawPin, _ := hex.DecodeString(pinHex)
	wantPin := base64.StdEncoding.EncodeToString(rawPin)
	if tlsMap["certificate_public_key_sha256"] != wantPin {
		t.Errorf("pin = %v, want %q", tlsMap["certificate_public_key_sha256"], wantPin)
	}
}

func TestSingboxRealityDefaultsUTLS(t *testing.T) {
	link := "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=reality&sni=www.microsoft.com&pbk=PUBLICKEY123&type=tcp#x"
	ob, err := singboxOutbound(link, "vless")
	if err != nil {
		t.Fatal(err)
	}
	tlsMap, _ := ob["tls"].(map[string]any)
	utls, _ := tlsMap["utls"].(map[string]any)
	if utls["fingerprint"] != "chrome" {
		t.Errorf("reality without fp: utls = %v, want chrome fingerprint (sing-box requires uTLS for reality)", tlsMap["utls"])
	}

	linkFP := "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=reality&sni=www.microsoft.com&fp=firefox&pbk=PUBLICKEY123&type=tcp#x"
	ob, err = singboxOutbound(linkFP, "vless")
	if err != nil {
		t.Fatal(err)
	}
	tlsMap, _ = ob["tls"].(map[string]any)
	utls, _ = tlsMap["utls"].(map[string]any)
	if utls["fingerprint"] != "firefox" {
		t.Errorf("reality with fp=firefox: utls = %v, want firefox kept", tlsMap["utls"])
	}
}

func TestSingboxFlowNormalization(t *testing.T) {
	link := "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBLICKEY123&flow=xtls-rprx-vision-udp443&type=tcp#x"
	ob, err := singboxOutbound(link, "vless")
	if err != nil {
		t.Fatal(err)
	}
	if ob["flow"] != "xtls-rprx-vision" {
		t.Errorf("flow = %v, want xtls-rprx-vision (sing-box has no udp443 variant)", ob["flow"])
	}

	bad := "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls&flow=some-future-flow&type=tcp#x"
	if _, err := singboxOutbound(bad, "vless"); err == nil {
		t.Error("unknown flow accepted, want error")
	}
}

func TestSingboxRejectsUnsupported(t *testing.T) {
	cases := []string{
		"vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls&type=xhttp#x",
		"vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls&type=splithttp#x",
		"vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=tls&type=kcp#x",
		"vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=reality&type=tcp#x",
		"vless://11111111-2222-3333-4444-555555555555@a.example.com:443?encryption=mlkem768x25519plus&type=tcp#x",
		"trojan://@a.example.com:443#x",
	}
	for _, link := range cases {
		proto := protocolOf(link)
		if _, err := singboxOutbound(link, proto); err == nil {
			t.Errorf("singboxOutbound(%q) succeeded, want error", link)
		}
	}
}
