package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func fixtureLAN() []LAN {
	return []LAN{{netip.MustParsePrefix("192.168.11.0/24"), netip.MustParseAddr("192.168.11.2")}}
}
func TestLAN(t *testing.T) {
	l := fixtureLAN()
	for _, s := range []string{"192.168.11.20", "192.168.11.254"} {
		if _, e := allowedIP(s, l); e != nil {
			t.Fatal(e)
		}
	}
	for _, s := range []string{"8.8.8.8", "127.0.0.1", "169.254.1.1", "192.168.12.1", "192.168.11.2", "192.168.11.0", "192.168.11.255", "http://192.168.11.10", "192.168.11.10:80", "::ffff:192.168.11.10"} {
		if _, e := allowedIP(s, l); e == nil {
			t.Fatalf("accepted %s", s)
		}
	}
	for _, s := range []string{"192.168.11.0/24", "192.168.11.0/30"} {
		if _, e := allowedCIDR(s, l); e != nil {
			t.Fatal(e)
		}
	}
	for _, s := range []string{"192.168.0.0/16", "192.168.12.0/24", "192.168.11.3/24", "0.0.0.0/0", "192.168.11.2/32", "127.0.0.0/24"} {
		if _, e := allowedCIDR(s, l); e == nil {
			t.Fatalf("accepted %s", s)
		}
	}
}

const sample = `{"hashRate":1200.5,"hashRate_1m":1190,"temp":61,"temp2":-1,"vrTemp":76,"power":20.1,"sharesAccepted":800,"sharesRejected":6,"bestDiff":3446216527,"poolDifficulty":2048,"uptimeSeconds":999,"version":"v2.15.4","boardVersion":"602","ASICModel":"BM1370","axeOSVersion":"Unified","stratumURL":"mininghashpool.com","stratumPort":4661,"stratumUser":"NEVER_EXPOSE_WALLET","stratumPassword":"NEVER_EXPOSE_PASSWORD","wifiSSID":"NEVER_EXPOSE_WIFI"}`

func TestDecode(t *testing.T) {
	d, e := decodeInfo(strings.NewReader(sample), "192.168.11.20")
	if e != nil || *d.Hashrate != 1200.5 || d.Temp2 != nil || *d.Best != 3446216527 || d.PoolPort != 4661 {
		t.Fatal(d, e)
	}
	b, _ := json.Marshal(d)
	if strings.Contains(string(b), "NEVER_EXPOSE") {
		t.Fatal("privacy leak")
	}
	if _, e = decodeInfo(strings.NewReader(`{"hashRate":123,"version":"x"}`), "x"); e == nil {
		t.Fatal("accepted generic response")
	}
	if cleanPoolHost("user:passwd@pool.example") != "" {
		t.Fatal("credentials exposed")
	}
	if _, v := parseBest(json.RawMessage(`"arbitrary credential"`)); v != "" {
		t.Fatal("untrusted display")
	}
}
func TestActualHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("write")
		}
		switch r.URL.Path {
		case "/info":
			fmt.Fprint(w, sample)
		case "/redirect":
			http.Redirect(w, r, "/info", 302)
		case "/large":
			fmt.Fprint(w, strings.Repeat("a", 65537))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	d, e := readDevice(context.Background(), c, srv.URL+"/info", "192.168.11.20")
	if e != nil || d.Firmware != "v2.15.4" {
		t.Fatal(e)
	}
	for _, p := range []string{"/redirect", "/large", "/missing"} {
		if _, e := readDevice(context.Background(), c, srv.URL+p, "x"); e == nil {
			t.Fatal(p)
		}
	}
}
func TestDiscoveryBound(t *testing.T) {
	l := fixtureLAN()
	p, _ := allowedCIDR("192.168.11.0/24", l)
	seen := make(chan netip.Addr, 260)
	ds := discover(context.Background(), p, l, func(_ context.Context, a netip.Addr) (Device, error) { seen <- a; return Device{IP: a.String()}, nil })
	if len(ds) != 253 || len(seen) != 253 {
		t.Fatalf("count %d", len(ds))
	}
	close(seen)
	for a := range seen {
		if !p.Contains(a) || a == l[0].Own {
			t.Fatal(a)
		}
	}
}
func TestHandshake(t *testing.T) {
	a, b := net.Pipe()
	done := make(chan bool)
	go func() {
		defer b.Close()
		d := json.NewDecoder(b)
		var m map[string]any
		for i, expected := range []string{"mining.configure", "mining.subscribe"} {
			if d.Decode(&m) != nil || m["method"] != expected {
				t.Error("unexpected method", i)
				return
			}
		}
		fmt.Fprintln(b, `{"id":2,"result":[[],"aabbccdd",4],"error":null}`)
		fmt.Fprintln(b, `{"id":1,"result":{"version-rolling":true,"version-rolling.mask":"1fffe000"},"error":null}`)
		done <- true
	}()
	p := handshake(a)
	if !p.Subscribe || !p.VersionRolling || p.Extranonce2 != 4 {
		t.Fatal(p)
	}
	<-done
}
func TestHTTPGuards(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = ctx
	a := &App{host: "127.0.0.1:1234", token: strings.Repeat("a", 64), discoverLock: make(chan struct{}, 1), probeLock: make(chan struct{}, 1), deviceLock: make(chan struct{}, 4), stop: cancel}
	run := func(method, path, host, token, origin, body string) int {
		r := httptest.NewRequest(method, "http://127.0.0.1:1234"+path, strings.NewReader(body))
		r.Host = host
		r.Header.Set("X-PoolPilot-Token", token)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.handler(w, r)
		return w.Code
	}
	h := a.host
	o := "http://" + h
	if run("GET", "/api/config", h, a.token, "", "") != 200 {
		t.Fatal("config")
	}
	if run("GET", "/api/config", "evil.test", a.token, "", "") != 403 || run("GET", "/api/config", h, "x", "", "") != 403 || run("POST", "/api/device", h, a.token, "https://evil.test", `{"ip":"8.8.8.8"}`) != 403 || run("POST", "/api/discover", h, a.token, o, `{"cidr":"192.168.0.0/16","confirm":true}`) != 400 || run("POST", "/api/discover", h, a.token, o, `{"cidr":"192.168.1.0/24","confirm":false}`) != 400 || run("POST", "/api/anything", h, a.token, o, `{}`) != 405 {
		t.Fatal("guard failed")
	}
	if run("POST", "/api/device", h, a.token, o, `{"ip":"8.8.8.8","password":"secret"}`) != 400 {
		t.Fatal("unknown fields")
	}
}
func TestStatsFresh(t *testing.T) {
	now := time.Now().Unix()
	s := fmt.Sprintf(`{"generated_at":%d,"coins":{"BTC":{"fresh":true,"network_difficulty":123,"windows":{"5m":123000},"sessions":{"active":2},"stratum":{"ready":true}},"BCH":{"fresh":false,"network_difficulty":456,"windows":{"5m":99}},"IGNORED":{"fresh":true}}}`, now)
	d, e := decodePublic(strings.NewReader(s), now)
	if e != nil || len(d.Coins) != 2 || *d.Coins["BTC"].Difficulty != 123 || d.Coins["BCH"].Difficulty != nil {
		t.Fatal(d, e)
	}
	if _, e = decodePublic(strings.NewReader(s), now+181); e == nil {
		t.Fatal("stale accepted")
	}
}
func TestNoPrivateProbe(t *testing.T) {
	if testPool(context.Background(), "bch-private").Error != "pool_not_available" {
		t.Fatal("private probe allowed")
	}
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "169.254.1.1", "::1"} {
		if publicAddr(netip.MustParseAddr(s)) {
			t.Fatal(s)
		}
	}
	if !publicAddr(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("public address rejected")
	}
	_ = io.EOF
}
