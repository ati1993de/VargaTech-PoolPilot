package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const version = "0.2.0"

//go:embed web/*
var ui embed.FS

type Pool struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Coin    string `json:"coin"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	URL     string `json:"url"`
	Owned   bool   `json:"owned"`
	Private bool   `json:"private"`
	Beta    bool   `json:"beta"`
}

var pools = []Pool{
	{"mhp-btc", "MiningHashPool BTC", "BTC", "mininghashpool.com", 4661, "https://mininghashpool.com/pool/btc/", true, false, false},
	{"mhp-bch", "MiningHashPool BCH", "BCH", "mininghashpool.com", 4662, "https://mininghashpool.com/pool/bch/", true, false, false},
	{"mhp-vmesh", "MiningHashPool VMESH", "VMESH", "mininghashpool.com", 4663, "https://mininghashpool.com/pool/vmesh/", true, false, true},
	{"mergedsolo", "BTC + VMESH MergedSOLO", "BTC/VMESH", "mergedsolo.vargamesh.com", 3950, "https://mergedsolo.vargamesh.com/", true, false, false},
	{"bchmerged", "BCH + VMESH Merged", "BCH/VMESH", "bchmerged.vargamesh.com", 3952, "https://bchmerged.vargamesh.com/", true, false, false},
	{"btchashpool", "BTCHashPool", "BTC", "btchashpool.de", 3350, "https://www.btchashpool.de/en/", true, false, false},
	{"bch-private", "Private BCH SOLO", "BCH", "", 0, "", true, true, false},
	{"ckpool", "Solo CKPool", "BTC", "stratum.ckpool.org", 3333, "https://solo.ckpool.org/", false, false, false},
	{"publicpool", "Public Pool SOLO", "BTC", "public-pool.io", 3333, "https://web.public-pool.io/", false, false, false},
}
var privateRanges = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")}

func privateIPv4(a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	for _, p := range privateRanges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

type LAN struct {
	Prefix netip.Prefix
	Own    netip.Addr
}

func localLANs() []LAN {
	var out []LAN
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := i.Addrs()
		for _, raw := range as {
			p, e := netip.ParsePrefix(raw.String())
			if e == nil && privateIPv4(p.Addr()) {
				out = append(out, LAN{p.Masked(), p.Addr()})
			}
		}
	}
	return out
}
func allowedIP(raw string, lans []LAN) (netip.Addr, error) {
	a, e := netip.ParseAddr(raw)
	if e != nil || !privateIPv4(a) {
		return netip.Addr{}, errors.New("private_ipv4_required")
	}
	for _, l := range lans {
		if l.Prefix.Contains(a) && a != l.Own && a != l.Prefix.Addr() && a != lastIP(l.Prefix) {
			return a, nil
		}
	}
	return netip.Addr{}, errors.New("not_direct_lan")
}
func lastIP(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	n := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	if p.Bits() < 32 {
		n |= uint32(1<<(32-p.Bits())) - 1
	}
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}
func allowedCIDR(raw string, lans []LAN) (netip.Prefix, error) {
	p, e := netip.ParsePrefix(raw)
	if e != nil || p != p.Masked() || !privateIPv4(p.Addr()) || p.Bits() < 24 || p.Bits() > 30 {
		return netip.Prefix{}, errors.New("invalid_scan_cidr")
	}
	for _, l := range lans {
		if l.Prefix.Contains(p.Addr()) && l.Prefix.Contains(lastIP(p)) {
			return p, nil
		}
	}
	return netip.Prefix{}, errors.New("not_direct_lan")
}
func suggestions(lans []LAN) []string {
	m := map[string]bool{}
	for _, l := range lans {
		bits := l.Prefix.Bits()
		if bits < 24 {
			bits = 24
		}
		if bits <= 30 {
			m[netip.PrefixFrom(l.Own, bits).Masked().String()] = true
		}
	}
	out := []string{}
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
func cleanText(s string, n int) string {
	s = strings.TrimSpace(s)
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
	if len(s) > n {
		s = s[:n]
	}
	return s
}
func cleanPoolHost(s string) string {
	s = cleanText(s, 255)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "stratum+tcp://" + s
	}
	u, e := url.Parse(s)
	if e != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return ""
	}
	return cleanText(u.Hostname(), 253)
}
func metric(v *float64, low, high float64) *float64 {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) || *v < low || *v > high {
		return nil
	}
	return v
}

type rawInfo struct {
	HashRate       *float64        `json:"hashRate"`
	HashRate1m     *float64        `json:"hashRate_1m"`
	Temp           *float64        `json:"temp"`
	Temp2          *float64        `json:"temp2"`
	VRTemp         *float64        `json:"vrTemp"`
	Power          *float64        `json:"power"`
	Accepted       *float64        `json:"sharesAccepted"`
	Rejected       *float64        `json:"sharesRejected"`
	Best           json.RawMessage `json:"bestDiff"`
	PoolDifficulty *float64        `json:"poolDifficulty"`
	Uptime         *float64        `json:"uptimeSeconds"`
	Version        string          `json:"version"`
	AxeOSVersion   string          `json:"axeOSVersion"`
	ASICModel      string          `json:"ASICModel"`
	DeviceModel    string          `json:"deviceModel"`
	BoardVersion   string          `json:"boardVersion"`
	StratumURL     string          `json:"stratumURL"`
	StratumPort    int             `json:"stratumPort"`
	Pools          []struct {
		URL  string `json:"stratumURL"`
		Port int    `json:"stratumPort"`
	} `json:"pools"`
}
type Device struct {
	identity        string
	ConfigSupported bool     `json:"config_supported"`
	IP              string   `json:"ip"`
	Hashrate        *float64 `json:"hashrate_ghs"`
	Hashrate1m      *float64 `json:"hashrate_1m_ghs"`
	Temp            *float64 `json:"temperature_c"`
	Temp2           *float64 `json:"temperature2_c"`
	VRTemp          *float64 `json:"vr_temperature_c"`
	Power           *float64 `json:"power_w"`
	Accepted        *float64 `json:"accepted"`
	Rejected        *float64 `json:"rejected"`
	Best            *float64 `json:"best_share"`
	BestDisplay     string   `json:"best_share_display"`
	Difficulty      *float64 `json:"pool_difficulty"`
	Uptime          *float64 `json:"uptime_seconds"`
	Firmware        string   `json:"firmware"`
	AxeOS           string   `json:"axeos"`
	ASIC            string   `json:"asic"`
	Model           string   `json:"model"`
	Board           string   `json:"board"`
	PoolHost        string   `json:"pool_host"`
	PoolPort        int      `json:"pool_port"`
	Observed        int64    `json:"observed_at"`
}

func parseBest(raw json.RawMessage) (*float64, string) {
	var n float64
	if json.Unmarshal(raw, &n) == nil && string(raw) != "null" {
		return metric(&n, 0, 1e50), ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		s = cleanText(s, 30)
		if s != "" {
			v, e := strconv.ParseFloat(s, 64)
			if e == nil {
				return metric(&v, 0, 1e50), ""
			}
			if regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?[kKMGTPE]?$`).MatchString(s) {
				return nil, s
			}
			return nil, ""
		}
	}
	return nil, ""
}
func decodeInfo(r io.Reader, ip string) (Device, error) {
	var x rawInfo
	raw, e := io.ReadAll(io.LimitReader(r, 65537))
	if e != nil || len(raw) > 65536 || json.Unmarshal(raw, &x) != nil {
		return Device{}, errors.New("not_compatible")
	}
	var cfg configInfo
	supported := json.Unmarshal(raw, &cfg) == nil && configSupported(cfg)
	if x.HashRate == nil || x.Version == "" || (x.ASICModel == "" && x.BoardVersion == "" && x.AxeOSVersion == "" && x.DeviceModel == "") {
		return Device{}, errors.New("not_compatible")
	}
	best, bd := parseBest(x.Best)
	host, port := cleanPoolHost(x.StratumURL), x.StratumPort
	if host == "" && len(x.Pools) > 0 {
		host, port = cleanPoolHost(x.Pools[0].URL), x.Pools[0].Port
	}
	if port < 1 || port > 65535 {
		port = 0
	}
	return Device{IP: ip, identity: macIdentity(cfg.MAC), ConfigSupported: supported, Hashrate: metric(x.HashRate, 0, 1e12), Hashrate1m: metric(x.HashRate1m, 0, 1e12), Temp: metric(x.Temp, 0, 150), Temp2: metric(x.Temp2, 0, 150), VRTemp: metric(x.VRTemp, 0, 200), Power: metric(x.Power, 0, 100000), Accepted: metric(x.Accepted, 0, 1e18), Rejected: metric(x.Rejected, 0, 1e18), Best: best, BestDisplay: bd, Difficulty: metric(x.PoolDifficulty, 0, 1e50), Uptime: metric(x.Uptime, 0, 1e12), Firmware: cleanText(x.Version, 80), AxeOS: cleanText(x.AxeOSVersion, 80), ASIC: cleanText(x.ASICModel, 60), Model: cleanText(x.DeviceModel, 60), Board: cleanText(x.BoardVersion, 60), PoolHost: host, PoolPort: port, Observed: time.Now().Unix()}, nil
}
func deviceHTTP(ctx context.Context, a netip.Addr) (Device, error) {
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 1200 * time.Millisecond}).DialContext, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 2200 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return readDevice(ctx, client, "http://"+a.String()+"/api/system/info", a.String())
}
func readDevice(ctx context.Context, client *http.Client, endpoint, ip string) (Device, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	res, e := client.Do(req)
	if e != nil {
		return Device{}, errors.New("device_unreachable")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.ContentLength > 65536 {
		return Device{}, errors.New("not_compatible")
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	if e != nil || len(raw) > 65536 {
		return Device{}, errors.New("invalid_response")
	}
	return decodeInfo(strings.NewReader(string(raw)), ip)
}
func discover(ctx context.Context, p netip.Prefix, lans []LAN, probe func(context.Context, netip.Addr) (Device, error)) []Device {
	jobs := make(chan netip.Addr)
	var wg sync.WaitGroup
	var mu sync.Mutex
	out := []Device{}
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for a := range jobs {
				d, e := probe(ctx, a)
				if e == nil {
					mu.Lock()
					out = append(out, d)
					mu.Unlock()
				}
			}
		}()
	}
	for a := p.Addr().Next(); a.IsValid() && a != lastIP(p); a = a.Next() {
		if _, e := allowedIP(a.String(), lans); e != nil {
			continue
		}
		select {
		case jobs <- a:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return out
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

type Probe struct {
	Connected      bool   `json:"connected"`
	Configure      bool   `json:"configure_supported"`
	VersionRolling bool   `json:"version_rolling"`
	Subscribe      bool   `json:"subscribe_ok"`
	Extranonce2    int    `json:"extranonce2_bytes"`
	LatencyMS      int64  `json:"latency_ms"`
	Error          string `json:"error,omitempty"`
}

func publicAddr(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast() && !a.IsUnspecified() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}
func dialPublic(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, e := net.SplitHostPort(addr)
	if e != nil {
		return nil, e
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if e != nil {
		return nil, e
	}
	d := net.Dialer{Timeout: 2500 * time.Millisecond}
	for i, a := range ips {
		if i >= 6 {
			break
		}
		if publicAddr(a.Unmap()) {
			c, e := d.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
			if e == nil {
				return c, nil
			}
		}
	}
	return nil, errors.New("public_endpoint_unreachable")
}
func handshake(conn net.Conn) Probe {
	defer conn.Close()
	p := Probe{Connected: true}
	start := time.Now()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	enc := json.NewEncoder(conn)
	r := bufio.NewReaderSize(conn, 65536)
	reqs := []map[string]any{{"id": 1, "method": "mining.configure", "params": []any{[]string{"version-rolling"}, map[string]any{"version-rolling.mask": "1fffe000", "version-rolling.min-bit-count": 2}}}, {"id": 2, "method": "mining.subscribe", "params": []string{"VargaTech-PoolPilot/0.2.0"}}}
	for _, q := range reqs {
		if e := enc.Encode(q); e != nil {
			p.Error = "protocol_write_failed"
			return p
		}
	}
	gotConfigure, gotSubscribe := false, false
	for i := 0; i < 24; i++ {
		line, e := r.ReadSlice('\n')
		if e != nil {
			if !p.Subscribe {
				p.Error = "protocol_timeout_or_invalid"
			}
			break
		}
		var m struct {
			ID     json.RawMessage `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal(line, &m) != nil || len(m.ID) == 0 {
			continue
		}
		if string(m.ID) == "1" {
			gotConfigure = true
			var v map[string]any
			if json.Unmarshal(m.Result, &v) == nil && v != nil {
				p.Configure = true
				p.VersionRolling = v["version-rolling"] == true
			}
		}
		if string(m.ID) == "2" {
			gotSubscribe = true
			var v []json.RawMessage
			if json.Unmarshal(m.Result, &v) == nil && len(v) >= 3 {
				var en string
				var size int
				if json.Unmarshal(v[1], &en) == nil && len(en) > 0 && len(en) <= 128 && json.Unmarshal(v[2], &size) == nil && size >= 1 && size <= 64 {
					if _, e := hex.DecodeString(en); e == nil {
						p.Subscribe = true
						p.Extranonce2 = size
					}
				}
			}
			if !p.Subscribe {
				p.Error = "subscribe_rejected"
			}
		}
		if gotConfigure && gotSubscribe {
			break
		}
	}
	p.LatencyMS = time.Since(start).Milliseconds()
	return p
}
func testPool(ctx context.Context, id string) Probe {
	for _, p := range pools {
		if p.ID == id && !p.Private {
			c, e := dialPublic(ctx, "tcp", net.JoinHostPort(p.Host, strconv.Itoa(p.Port)))
			if e != nil {
				return Probe{Error: "pool_unreachable"}
			}
			return handshake(c)
		}
	}
	return Probe{Error: "pool_not_available"}
}

type PublicCoin struct {
	Fresh      bool                `json:"fresh"`
	Difficulty *float64            `json:"network_difficulty"`
	Windows    map[string]*float64 `json:"windows"`
	Sessions   struct {
		Connected *float64 `json:"connected"`
		Active    *float64 `json:"active"`
		Idle      *float64 `json:"idle"`
	} `json:"sessions"`
	Stratum struct {
		Ready     *bool `json:"ready"`
		Listening *bool `json:"listening"`
		Vardiff   *bool `json:"vardiff"`
	} `json:"stratum"`
}
type PublicStats struct {
	Generated int64                 `json:"generated_at"`
	Coins     map[string]PublicCoin `json:"coins"`
}

func decodePublic(r io.Reader, now int64) (PublicStats, error) {
	var p PublicStats
	d := json.NewDecoder(io.LimitReader(r, 2_000_001))
	if e := d.Decode(&p); e != nil {
		return p, errors.New("stats_unavailable")
	}
	var rest any
	if d.Decode(&rest) != io.EOF || p.Generated <= 0 || p.Generated > now+5 || now-p.Generated > 180 {
		return PublicStats{}, errors.New("stats_stale")
	}
	safe := map[string]PublicCoin{}
	for _, coin := range []string{"BTC", "BCH", "VMESH"} {
		c, ok := p.Coins[coin]
		if !ok {
			continue
		}
		if !c.Fresh {
			c.Difficulty = nil
			c.Windows = nil
			c.Sessions = struct {
				Connected *float64 `json:"connected"`
				Active    *float64 `json:"active"`
				Idle      *float64 `json:"idle"`
			}{}
			c.Stratum = struct {
				Ready     *bool `json:"ready"`
				Listening *bool `json:"listening"`
				Vardiff   *bool `json:"vardiff"`
			}{}
		}
		c.Difficulty = metric(c.Difficulty, 1, 1e50)
		w := map[string]*float64{}
		for _, k := range []string{"1m", "5m", "1h", "24h"} {
			w[k] = metric(c.Windows[k], 0, 1e30)
		}
		c.Windows = w
		c.Sessions.Connected = metric(c.Sessions.Connected, 0, 1e9)
		c.Sessions.Active = metric(c.Sessions.Active, 0, 1e9)
		c.Sessions.Idle = metric(c.Sessions.Idle, 0, 1e9)
		safe[coin] = c
	}
	p.Coins = safe
	return p, nil
}
func publicStats(ctx context.Context) (PublicStats, error) {
	tr := &http.Transport{Proxy: nil, DialContext: dialPublic, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://mininghashpool.com/stats-v2/status.json", nil)
	res, e := client.Do(req)
	if e != nil {
		return PublicStats{}, errors.New("stats_unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.ContentLength > 2_000_000 {
		return PublicStats{}, errors.New("stats_unavailable")
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 2_000_001))
	if e != nil || len(raw) > 2_000_000 {
		return PublicStats{}, errors.New("stats_unavailable")
	}
	return decodePublic(strings.NewReader(string(raw)), time.Now().Unix())
}

const autoInterval = 5 * time.Minute

type autoDiscovery struct {
	mu         sync.Mutex
	enabled    bool
	cidr       netip.Prefix
	last       time.Time
	cancel     context.CancelFunc
	generation uint64
}

func (a *autoDiscovery) enable(raw string, confirmed bool, lans []LAN) error {
	if !confirmed {
		return errors.New("confirmation_required")
	}
	p, e := allowedCIDR(raw, lans)
	if e != nil {
		return e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.enabled {
		return errors.New("auto_already_enabled")
	}
	if a.cancel != nil {
		a.cancel()
		a.cancel = nil
	}
	a.generation++
	a.enabled = true
	a.cidr = p
	// Preserve previous attempt cooldown across opt-out/re-enable to prevent rapid sweeps.
	return nil
}
func (a *autoDiscovery) disable() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.enabled = false
	a.cidr = netip.Prefix{}
	a.generation++
	if a.cancel != nil {
		a.cancel()
		a.cancel = nil
	}
}
func (a *autoDiscovery) status(now time.Time) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	next := int64(0)
	if !a.last.IsZero() {
		next = a.last.Add(autoInterval).Unix()
	}
	cidr := ""
	if a.enabled {
		cidr = a.cidr.String()
	}
	return map[string]any{"enabled": a.enabled, "cidr": cidr, "running": a.cancel != nil, "next_scan_at": next, "interval_seconds": int(autoInterval / time.Second), "now": now.Unix()}
}
func (a *autoDiscovery) begin(parent context.Context, now time.Time, lans []LAN) (context.Context, netip.Prefix, func(), error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.enabled {
		return nil, netip.Prefix{}, nil, errors.New("auto_not_enabled")
	}
	if a.cancel != nil {
		return nil, netip.Prefix{}, nil, errors.New("busy")
	}
	if !a.last.IsZero() && now.Before(a.last.Add(autoInterval)) {
		return nil, netip.Prefix{}, nil, errors.New("auto_cooldown")
	}
	p, e := allowedCIDR(a.cidr.String(), lans)
	if e != nil {
		a.enabled = false
		a.cidr = netip.Prefix{}
		return nil, netip.Prefix{}, nil, errors.New("network_changed")
	}
	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	a.cancel = cancel
	a.last = now
	a.generation++
	g := a.generation
	return ctx, p, func() {
		cancel()
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.generation == g {
			a.cancel = nil
		}
	}, nil
}

type App struct {
	configs      configState
	configLock   chan struct{}
	auto         autoDiscovery
	manualMu     sync.Mutex
	lastManual   time.Time
	host, token  string
	server       *http.Server
	discoverLock chan struct{}
	probeLock    chan struct{}
	deviceLock   chan struct{}
	stop         context.CancelFunc
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}
func readBody(w http.ResponseWriter, r *http.Request, target any) bool {
	if strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json" {
		fail(w, 415, "json_required")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil {
		fail(w, 400, "invalid_request")
		return false
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		fail(w, 400, "invalid_request")
		return false
	}
	return true
}
func lock(ch chan struct{}) bool {
	select {
	case ch <- struct{}{}:
		return true
	default:
		return false
	}
}
func (a *App) handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self';script-src 'self';style-src 'self';img-src 'self' data:;connect-src 'self';frame-ancestors 'none';base-uri 'none';form-action 'none';object-src 'none'")
	if r.Host != a.host {
		fail(w, 403, "invalid_host")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		token := r.Header.Get("X-PoolPilot-Token")
		if subtle.ConstantTimeCompare([]byte(token), []byte(a.token)) != 1 {
			fail(w, 403, "invalid_token")
			return
		}
		if r.Method == "POST" && r.Header.Get("Origin") != "http://"+a.host {
			fail(w, 403, "invalid_origin")
			return
		}
		switch r.URL.Path {
		case "/api/config":
			if r.Method != "GET" {
				break
			}
			writeJSON(w, 200, map[string]any{"version": version, "pools": pools, "subnets": suggestions(localLANs()), "discovery": a.auto.status(time.Now())})
			return
		case "/api/device":
			if r.Method != "POST" {
				break
			}
			var b struct {
				IP string `json:"ip"`
			}
			if !readBody(w, r, &b) {
				return
			}
			ip, e := allowedIP(b.IP, localLANs())
			if e != nil {
				fail(w, 400, e.Error())
				return
			}
			if !lock(a.deviceLock) {
				fail(w, 429, "busy")
				return
			}
			defer func() { <-a.deviceLock }()
			d, e := deviceHTTP(r.Context(), ip)
			if e != nil {
				fail(w, 502, e.Error())
				return
			}
			a.configs.remember(d)
			writeJSON(w, 200, d)
			return
		case "/api/discovery/status":
			if r.Method != "GET" {
				break
			}
			writeJSON(w, 200, a.auto.status(time.Now()))
			return
		case "/api/discovery/enable":
			if r.Method != "POST" {
				break
			}
			var b struct {
				CIDR    string `json:"cidr"`
				Confirm bool   `json:"confirm"`
			}
			if !readBody(w, r, &b) {
				return
			}
			if e := a.auto.enable(b.CIDR, b.Confirm, localLANs()); e != nil {
				fail(w, 400, e.Error())
				return
			}
			writeJSON(w, 200, a.auto.status(time.Now()))
			return
		case "/api/discovery/disable":
			if r.Method != "POST" {
				break
			}
			var b struct{}
			if !readBody(w, r, &b) {
				return
			}
			a.auto.disable()
			writeJSON(w, 200, a.auto.status(time.Now()))
			return
		case "/api/discovery/scan":
			if r.Method != "POST" {
				break
			}
			var b struct{}
			if !readBody(w, r, &b) {
				return
			}
			if !lock(a.discoverLock) {
				fail(w, 429, "busy")
				return
			}
			defer func() { <-a.discoverLock }()
			l := localLANs()
			ctx, p, finish, e := a.auto.begin(r.Context(), time.Now(), l)
			if e != nil {
				status := 400
				if e.Error() == "auto_cooldown" || e.Error() == "busy" {
					status = 429
				}
				fail(w, status, e.Error())
				return
			}
			defer finish()
			devices := discover(ctx, p, l, deviceHTTP)
			for _, d := range devices {
				a.configs.remember(d)
			}
			cancelled := ctx.Err() != nil
			finish()
			writeJSON(w, 200, map[string]any{"devices": devices, "timed_out": cancelled, "discovery": a.auto.status(time.Now())})
			return
		case "/api/discover":
			if r.Method != "POST" {
				break
			}
			var b struct {
				CIDR    string `json:"cidr"`
				Confirm bool   `json:"confirm"`
			}
			if !readBody(w, r, &b) {
				return
			}
			if !b.Confirm {
				fail(w, 400, "confirmation_required")
				return
			}
			l := localLANs()
			p, e := allowedCIDR(b.CIDR, l)
			if e != nil {
				fail(w, 400, e.Error())
				return
			}
			if !lock(a.discoverLock) {
				fail(w, 429, "busy")
				return
			}
			defer func() { <-a.discoverLock }()
			if a.auto.status(time.Now())["enabled"] == true {
				fail(w, 409, "auto_enabled_use_disable")
				return
			}
			a.manualMu.Lock()
			if !a.lastManual.IsZero() && time.Since(a.lastManual) < 60*time.Second {
				a.manualMu.Unlock()
				fail(w, 429, "manual_cooldown")
				return
			}
			a.lastManual = time.Now()
			a.manualMu.Unlock()
			ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
			defer cancel()
			devices := discover(ctx, p, l, deviceHTTP)
			for _, d := range devices {
				a.configs.remember(d)
			}
			writeJSON(w, 200, map[string]any{"devices": devices, "timed_out": ctx.Err() != nil})
			return
		case "/api/config/preview":
			if r.Method != "POST" {
				break
			}
			a.configEndpoint(w, r, false)
			return
		case "/api/config/apply":
			if r.Method != "POST" {
				break
			}
			a.configEndpoint(w, r, true)
			return
		case "/api/probe":
			if r.Method != "POST" {
				break
			}
			var b struct {
				ID string `json:"id"`
			}
			if !readBody(w, r, &b) {
				return
			}
			if !lock(a.probeLock) {
				fail(w, 429, "busy")
				return
			}
			defer func() { <-a.probeLock }()
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			writeJSON(w, 200, testPool(ctx, b.ID))
			return
		case "/api/public-stats":
			if r.Method != "GET" {
				break
			}
			if !lock(a.probeLock) {
				fail(w, 429, "busy")
				return
			}
			defer func() { <-a.probeLock }()
			d, e := publicStats(r.Context())
			if e != nil {
				fail(w, 502, e.Error())
				return
			}
			writeJSON(w, 200, d)
			return
		case "/api/stop":
			if r.Method != "POST" {
				break
			}
			var b struct {
				Confirm bool `json:"confirm"`
			}
			if !readBody(w, r, &b) {
				return
			}
			if !b.Confirm {
				fail(w, 400, "confirmation_required")
				return
			}
			writeJSON(w, 200, map[string]bool{"stopped": true})
			go func() { time.Sleep(150 * time.Millisecond); a.auto.disable(); a.stop() }()
			return
		}
		fail(w, 405, "unknown_method_or_route")
		return
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		fail(w, 405, "method_not_allowed")
		return
	}
	var name, ct string
	switch r.URL.Path {
	case "/":
		name = "index.html"
		ct = "text/html; charset=utf-8"
	case "/app.js":
		name = "app.js"
		ct = "application/javascript; charset=utf-8"
	case "/style.css":
		name = "style.css"
		ct = "text/css; charset=utf-8"
	default:
		http.NotFound(w, r)
		return
	}
	data, e := ui.ReadFile("web/" + name)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Write(data)
}
func openBrowser(address string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", address).Start()
	case "darwin":
		return exec.Command("open", address).Start()
	default:
		return exec.Command("xdg-open", address).Start()
	}
}
func main() {
	noBrowser := flag.Bool("no-browser", false, "Print local URL, do not open browser")
	showVersion := flag.Bool("version", false, "Print version")
	flag.Parse()
	if *showVersion {
		fmt.Println("VargaTech PoolPilot", version)
		return
	}
	random := make([]byte, 32)
	if _, e := rand.Read(random); e != nil {
		log.Fatal("Unable to create local token")
	}
	token := hex.EncodeToString(random)
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		log.Fatal("Unable to open local interface")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	a := &App{host: listener.Addr().String(), token: token, discoverLock: make(chan struct{}, 1), probeLock: make(chan struct{}, 1), deviceLock: make(chan struct{}, 4), configLock: make(chan struct{}, 1), stop: cancel}
	a.server = &http.Server{Handler: http.HandlerFunc(a.handler), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 55 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	address := "http://" + a.host + "/#" + token
	fmt.Println("VargaTech PoolPilot", version, "· Local URL:", address)
	if !*noBrowser {
		if e := openBrowser(address); e != nil {
			fmt.Println("Open the local URL above in your browser.")
		}
	}
	go func() {
		<-ctx.Done()
		stop, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		a.server.Shutdown(stop)
	}()
	if e := a.server.Serve(listener); e != nil && e != http.ErrServerClosed {
		log.Fatal("Local server stopped")
	}
}
