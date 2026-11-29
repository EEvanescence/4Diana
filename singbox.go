package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/EEvanescence/4Diana/internal/converter"
	"github.com/EEvanescence/4Diana/internal/tester"
)

const (
	singboxFileName   = "Singbox.json"
	singboxGroupTag   = "Rose Auto"
	singboxMaxProxies = 500
)

type singboxEntry struct {
	tag   string
	delay int
	ob    map[string]any
}

type singboxStats struct {
	Included       int
	SkippedProto   int
	SkippedCF      int
	SkippedConvert int
	Capped         int
}

func writeSingboxFile(results []tester.Result, named []string) {
	cfg, stats := buildSingboxConfig(results, named, loadCloudflareRanges())
	if stats.Included == 0 {
		fmt.Println("  sing-box: no convertible configs, skipping Singbox.json")
		return
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		fmt.Printf("Error encoding sing-box config: %v\n", err)
		return
	}
	if err := os.WriteFile(singboxFileName, append(data, '\n'), 0644); err != nil {
		fmt.Printf("Error writing sing-box file: %v\n", err)
		return
	}
	fmt.Printf("  sing-box: %d outbounds in %s (skipped: %d protocol, %d cloudflare, %d unconvertible, %d over cap)\n",
		stats.Included, singboxFileName, stats.SkippedProto, stats.SkippedCF, stats.SkippedConvert, stats.Capped)
}

func buildSingboxConfig(results []tester.Result, named []string, cfRanges []*net.IPNet) (map[string]any, singboxStats) {
	var stats singboxStats
	var entries []singboxEntry

	n := len(results)
	if len(named) < n {
		n = len(named)
	}
	for i := 0; i < n; i++ {
		line := named[i]
		proto := protocolOf(line)
		switch proto {
		case "vmess", "vless", "trojan", "hy2", "hysteria2":
		default:
			stats.SkippedProto++
			continue
		}

		if len(cfRanges) > 0 {
			host, _ := getHostPort(line, proto)
			if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ipInRanges(ip, cfRanges) {
				stats.SkippedCF++
				continue
			}
		}

		ob, err := singboxOutbound(line, proto)
		if err != nil {
			stats.SkippedConvert++
			continue
		}
		tag := clashName(line, proto, i+1)
		ob["tag"] = tag
		entries = append(entries, singboxEntry{tag: tag, delay: results[i].DelayMs, ob: ob})
	}

	sort.SliceStable(entries, func(a, b int) bool { return entries[a].delay < entries[b].delay })
	if len(entries) > singboxMaxProxies {
		stats.Capped = len(entries) - singboxMaxProxies
		entries = entries[:singboxMaxProxies]
	}

	seen := make(map[string]int, len(entries))
	tags := make([]string, 0, len(entries))
	outbounds := make([]any, 0, len(entries)+1)
	for _, e := range entries {
		tag := e.tag
		if count, dup := seen[tag]; dup {
			seen[tag] = count + 1
			tag = fmt.Sprintf("%s (%d)", tag, count+1)
			e.ob["tag"] = tag
		} else {
			seen[tag] = 1
		}
		tags = append(tags, tag)
		outbounds = append(outbounds, e.ob)
	}
	stats.Included = len(entries)

	outbounds = append(outbounds, map[string]any{
		"type":      "urltest",
		"tag":       singboxGroupTag,
		"outbounds": tags,
		"url":       clashTestURL,
		"interval":  "5m",
		"tolerance": clashTolerance,
	})

	cfg := map[string]any{
		"log": map[string]any{"level": "warn", "timestamp": true},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"type": "udp", "tag": "proxy-dns", "server": "1.1.1.1", "detour": singboxGroupTag},
				map[string]any{"type": "tcp", "tag": "direct-dns", "server": "8.8.8.8"},
				map[string]any{"type": "local", "tag": "local-dns"},
			},
			"final": "proxy-dns",
		},
		"inbounds": []any{
			map[string]any{
				"type":       "tun",
				"tag":        "tun-in",
				"address":    []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
				"mtu":        1500,
				"auto_route": true,
				"stack":      "mixed",
			},
			map[string]any{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"rules": []any{
				map[string]any{"protocol": "dns", "action": "hijack-dns"},
			},
			"final":                   singboxGroupTag,
			"auto_detect_interface":   true,
			"override_android_vpn":    true,
			"default_domain_resolver": "direct-dns",
		},
	}
	return cfg, stats
}

func singboxOutbound(line, proto string) (map[string]any, error) {
	switch proto {
	case "vmess":
		return sbVMess(line)
	case "vless":
		return sbVLESS(line)
	case "trojan":
		return sbTrojan(line)
	case "hy2", "hysteria2":
		return sbHy2(line)
	}
	return nil, fmt.Errorf("unsupported protocol %q", proto)
}

func sbTLS(serverName string, insecure bool, alpn, fp string) map[string]any {
	t := map[string]any{"enabled": true}
	if serverName != "" {
		t["server_name"] = serverName
	}
	if insecure {
		t["insecure"] = true
	}
	if alpn != "" {
		if parts := splitCSV(alpn); len(parts) > 0 {
			t["alpn"] = parts
		}
	}
	if fp != "" && fp != "unsafe" && fp != "random" {
		t["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	}
	return t
}

func sbVLESS(line string) (map[string]any, error) {
	u, err := url.Parse(line)
	if err != nil {
		return nil, err
	}
	params, _ := url.ParseQuery(u.RawQuery)
	port, err := clashPort(u.Port())
	if err != nil {
		return nil, err
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	if uuid == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("vless missing uuid/host")
	}
	if enc := params.Get("encryption"); enc != "" && enc != "none" {
		return nil, fmt.Errorf("vless encryption not supported by sing-box")
	}

	ob := map[string]any{
		"type":        "vless",
		"server":      u.Hostname(),
		"server_port": port,
		"uuid":        uuid,
	}
	if flow := params.Get("flow"); flow != "" {
		normalized, err := sbFlow(flow)
		if err != nil {
			return nil, err
		}
		ob["flow"] = normalized
	}

	security := strings.ToLower(params.Get("security"))
	switch security {
	case "tls":
		ob["tls"] = sbTLS(params.Get("sni"), clashInsecure(params), params.Get("alpn"), params.Get("fp"))
	case "reality":
		pbk := params.Get("pbk")
		if pbk == "" {
			return nil, fmt.Errorf("reality without public-key")
		}
		t := sbTLS(params.Get("sni"), clashInsecure(params), params.Get("alpn"), params.Get("fp"))
		if _, ok := t["utls"]; !ok {
			t["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
		}
		reality := map[string]any{"enabled": true, "public_key": pbk}
		if sid := params.Get("sid"); sid != "" {
			reality["short_id"] = sid
		}
		t["reality"] = reality
		ob["tls"] = t
	case "", "none":
	default:
		return nil, fmt.Errorf("vless security %q not supported by sing-box", security)
	}

	tr, err := sbTransport(params)
	if err != nil {
		return nil, err
	}
	if tr != nil {
		ob["transport"] = tr
	}
	return ob, nil
}

func sbFlow(flow string) (string, error) {
	switch flow {
	case "xtls-rprx-vision":
		return flow, nil
	case "xtls-rprx-vision-udp443":
		return "xtls-rprx-vision", nil
	}
	return "", fmt.Errorf("vless flow %q not supported by sing-box", flow)
}

func sbVMess(line string) (map[string]any, error) {
	decoded, err := decodeBase64([]byte(strings.TrimPrefix(line, "vmess://")))
	if err != nil {
		return nil, err
	}
	var d map[string]any
	if err := json.Unmarshal([]byte(decoded), &d); err != nil {
		return nil, err
	}

	addr := jsonStr(d, "add")
	id := jsonStr(d, "id")
	port, err := jsonPort(d, "port")
	if addr == "" || id == "" || err != nil {
		return nil, fmt.Errorf("vmess missing add/id/port")
	}
	aid, _ := jsonPort(d, "aid")
	cipher := jsonStr(d, "scy")
	if cipher == "" {
		cipher = jsonStr(d, "security")
	}

	ob := map[string]any{
		"type":        "vmess",
		"server":      addr,
		"server_port": port,
		"uuid":        id,
		"security":    clashVMessCipher(cipher),
		"alter_id":    aid,
	}

	host := jsonStr(d, "host")
	path := jsonStr(d, "path")
	if strings.EqualFold(jsonStr(d, "tls"), "tls") {
		sni := jsonStr(d, "sni")
		if sni == "" {
			sni = host
		}
		insecure := false
		for _, key := range []string{"insecure", "allowInsecure", "allow_insecure"} {
			if v := strings.ToLower(jsonStr(d, key)); v == "1" || v == "true" {
				insecure = true
			}
		}
		ob["tls"] = sbTLS(sni, insecure, jsonStr(d, "alpn"), jsonStr(d, "fp"))
	}

	network := strings.ToLower(jsonStr(d, "net"))
	switch network {
	case "", "tcp", "raw":
		if strings.EqualFold(jsonStr(d, "type"), "http") {
			return nil, fmt.Errorf("vmess tcp http header not supported by sing-box")
		}
	case "ws", "websocket":
		tr := map[string]any{"type": "ws"}
		if path != "" {
			tr["path"] = path
		}
		if host != "" {
			tr["headers"] = map[string]any{"Host": host}
		}
		ob["transport"] = tr
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if path != "" {
			tr["service_name"] = path
		}
		ob["transport"] = tr
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade"}
		if host != "" {
			tr["host"] = host
		}
		if path != "" {
			tr["path"] = path
		}
		ob["transport"] = tr
	case "h2", "http":
		tr := map[string]any{"type": "http"}
		if host != "" {
			tr["host"] = splitCSV(host)
		}
		if path != "" {
			tr["path"] = path
		}
		ob["transport"] = tr
	default:
		return nil, fmt.Errorf("vmess network %q not supported by sing-box", network)
	}
	return ob, nil
}

func sbTrojan(line string) (map[string]any, error) {
	u, err := url.Parse(line)
	if err != nil {
		return nil, err
	}
	params, _ := url.ParseQuery(u.RawQuery)
	port, err := clashPort(u.Port())
	if err != nil {
		return nil, err
	}
	password := ""
	if u.User != nil {
		password = u.User.Username()
	}
	if password == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("trojan missing password/host")
	}

	ob := map[string]any{
		"type":        "trojan",
		"server":      u.Hostname(),
		"server_port": port,
		"password":    password,
	}
	sni := params.Get("sni")
	if sni == "" {
		sni = params.Get("peer")
	}
	ob["tls"] = sbTLS(sni, clashInsecure(params), params.Get("alpn"), params.Get("fp"))

	tr, err := sbTransport(params)
	if err != nil {
		return nil, err
	}
	if tr != nil {
		ob["transport"] = tr
	}
	return ob, nil
}

func sbTransport(params url.Values) (map[string]any, error) {
	network := strings.ToLower(params.Get("type"))
	switch network {
	case "", "tcp", "raw":
		return nil, nil
	case "ws", "websocket":
		tr := map[string]any{"type": "ws"}
		if v := params.Get("path"); v != "" {
			tr["path"] = unescape(v)
		}
		if v := params.Get("host"); v != "" {
			tr["headers"] = map[string]any{"Host": v}
		}
		return tr, nil
	case "grpc":
		tr := map[string]any{"type": "grpc"}
		if v := params.Get("serviceName"); v != "" {
			tr["service_name"] = v
		}
		return tr, nil
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade"}
		if v := params.Get("host"); v != "" {
			tr["host"] = v
		}
		if v := params.Get("path"); v != "" {
			tr["path"] = unescape(v)
		}
		return tr, nil
	}
	return nil, fmt.Errorf("network %q not supported by sing-box", network)
}

func sbHy2(line string) (map[string]any, error) {
	cfg, err := converter.ParseHy2(line)
	if err != nil {
		return nil, err
	}

	ob := map[string]any{
		"type":     "hysteria2",
		"server":   cfg.Host,
		"password": cfg.Auth,
	}
	if cfg.Ports != "" {
		ports := sbPortRanges(cfg.Ports)
		if len(ports) == 0 {
			return nil, fmt.Errorf("hy2 invalid ports %q", cfg.Ports)
		}
		ob["server_ports"] = ports
		if secs, err := strconv.Atoi(cfg.HopInterval); err == nil && secs > 0 {
			ob["hop_interval"] = strconv.Itoa(secs) + "s"
		}
	} else {
		ob["server_port"] = cfg.Port
	}
	if cfg.ObfsType != "" {
		ob["obfs"] = map[string]any{"type": cfg.ObfsType, "password": cfg.ObfsPassword}
	}
	if v := sbMbps(cfg.Up); v > 0 {
		ob["up_mbps"] = v
	}
	if v := sbMbps(cfg.Down); v > 0 {
		ob["down_mbps"] = v
	}

	t := map[string]any{"enabled": true}
	if cfg.SNI != "" {
		t["server_name"] = cfg.SNI
	}
	if cfg.Insecure {
		t["insecure"] = true
	}
	if cfg.ALPN != "" {
		if parts := splitCSV(cfg.ALPN); len(parts) > 0 {
			t["alpn"] = parts
		}
	}
	if pin := sbPinBase64(cfg.PinSHA256); pin != "" {
		t["certificate_public_key_sha256"] = pin
	}
	ob["tls"] = t
	return ob, nil
}

func sbPortRanges(ports string) []string {
	var out []string
	for _, part := range strings.Split(ports, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		out = append(out, strings.Replace(part, "-", ":", 1))
	}
	return out
}

func sbMbps(v string) int {
	v = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "Mbps"))
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func sbPinBase64(pin string) string {
	pin = strings.TrimSpace(pin)
	if len(pin) != 64 {
		return ""
	}
	raw, err := hex.DecodeString(pin)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(raw)
}
