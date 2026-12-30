package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestAutoConsentCooldownCancel(t *testing.T) {
	l := fixtureLAN()
	var a autoDiscovery
	now := time.Now()
	if _, _, _, e := a.begin(context.Background(), now, l); e == nil {
		t.Fatal("scan without consent")
	}
	for _, cidr := range []string{"192.168.0.0/16", "192.168.12.0/24", "8.8.8.0/24"} {
		if a.enable(cidr, true, l) == nil {
			t.Fatal("unauthorized subnet")
		}
	}
	if a.enable("192.168.11.0/24", false, l) == nil {
		t.Fatal("consent required")
	}
	if e := a.enable("192.168.11.0/24", true, l); e != nil {
		t.Fatal(e)
	}
	ctx, p, finish, e := a.begin(context.Background(), now, l)
	if e != nil || p.String() != "192.168.11.0/24" {
		t.Fatal(e)
	}
	if _, _, _, e = a.begin(context.Background(), now, l); e == nil {
		t.Fatal("parallel scan")
	}
	a.disable()
	if ctx.Err() == nil {
		t.Fatal("disable did not cancel")
	}
	finish()
	if a.status(now)["enabled"] == true {
		t.Fatal("still enabled")
	}
	if e = a.enable("192.168.11.0/24", true, l); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = a.begin(context.Background(), now.Add(time.Minute), l); e == nil {
		t.Fatal("cooldown bypass")
	}
	if _, _, _, e = a.begin(context.Background(), now.Add(6*time.Minute), []LAN{{netip.MustParsePrefix("192.168.12.0/24"), netip.MustParseAddr("192.168.12.3")}}); e == nil || a.status(now)["enabled"] == true {
		t.Fatal("network change not blocked")
	}
}
func TestAddressChecks(t *testing.T) {
	cases := []struct {
		coin, addr string
		ok         bool
	}{{"BTC", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT", true}, {"BTC", "bc1qdw2puj3g4ypqyxql7dy3jw2f29u5q7fkvd584m", true}, {"BCH", "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a", true}, {"VMESH", "vm1qsfsgj70pdv86nguvexzvsflmcknz4lrsj87wx9", true}, {"BTC", "bc1qdw2puj3g4ypqyxql7dy3jw2f29u5q7fkvd584q", false}, {"BCH", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT", false}, {"VMESH", "bc1qdw2puj3g4ypqyxql7dy3jw2f29u5q7fkvd584m", false}, {"BTC", "vm1qsfsgj70pdv86nguvexzvsflmcknz4lrsj87wx9", false}, {"BCH", "qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a", false}, {"BCH", "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6q", false}}
	for _, c := range cases {
		if validPayout(c.coin, c.addr) != c.ok {
			t.Fatal(c.coin, c.ok)
		}
	}
}

const cfgFixture = `{"version":"v2.15.4","axeOSVersion":"Unified","macAddr":"02:00:00:00:00:01","primaryPoolIndex":0,"secondaryPoolIndex":1,"pools":[{"id":0,"stratumProtocol":"SV1","stratumURL":"old.example","stratumPort":3333,"stratumUser":"SYNTHETIC_OLD_USER","stratumPassword":"*****","stratumSuggestedDifficulty":0,"stratumExtranonceSubscribe":true,"stratumTLS":0,"stratumCert":"C","stratumDecodeCoinbase":true,"stratumV2ChannelType":"extended","stratumV2AuthorityPubkey":"","stratumV2RequireAuth":false},{"id":1,"stratumProtocol":"SV1","stratumURL":"fallback.example","stratumPort":3333,"stratumUser":"SYNTHETIC_FALLBACK_USER","stratumPassword":"*****","stratumSuggestedDifficulty":0,"stratumExtranonceSubscribe":true,"stratumTLS":0,"stratumCert":"C","stratumDecodeCoinbase":true,"stratumV2ChannelType":"extended","stratumV2AuthorityPubkey":"","stratumV2RequireAuth":false}],"hashRate":1200,"boardVersion":"602","ASICModel":"BM1370"}`

func cfgRequest() ConfigRequest {
	return ConfigRequest{IP: "192.168.11.20", PoolID: "mhp-btc", Address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyT", Worker: "fixture-worker", Password: "synthetic-x"}
}
func fixtureInfo(t *testing.T) configInfo {
	t.Helper()
	var x configInfo
	if e := json.Unmarshal([]byte(cfgFixture), &x); e != nil || !configSupported(x) {
		t.Fatal(e)
	}
	return x
}
func cloneInfo(x configInfo) configInfo {
	b, _ := json.Marshal(x)
	var y configInfo
	json.Unmarshal(b, &y)
	return y
}
func TestConfigEligibilityPrivacy(t *testing.T) {
	x := fixtureInfo(t)
	for _, mode := range []string{"unknown version", "TLS", "SV2", "same slots", "missing option", "missing MAC", "masked cert", "oversize cert", "nul cert"} {
		y := cloneInfo(x)
		switch mode {
		case "unknown version":
			y.Firmware = "custom"
		case "TLS":
			n := 1
			y.Pools[0].TLS = &n
		case "SV2":
			y.Pools[0].Protocol = "SV2"
		case "same slots":
			y.Secondary = y.Primary
		case "missing option":
			y.Pools[0].Extranonce = nil
		case "missing MAC":
			y.MAC = ""
		case "masked cert":
			v := "*****"
			y.Pools[0].Cert = &v
		case "oversize cert":
			v := strings.Repeat("X", 3001)
			y.Pools[0].Cert = &v
		case "nul cert":
			v := "X\x00Y"
			y.Pools[0].Cert = &v
		}
		if configSupported(y) {
			t.Fatal(mode)
		}
	}
	d, e := decodeInfo(strings.NewReader(cfgFixture), "192.168.11.20")
	if e != nil || !d.ConfigSupported || d.identity == "" {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(d)
	for _, s := range []string{"02:00:00:00:00:01", "SYNTHETIC_OLD_USER", "SYNTHETIC_FALLBACK_USER", "*****"} {
		if strings.Contains(string(raw), s) {
			t.Fatal("private data leak")
		}
	}
}
func TestConfigConsentBinding(t *testing.T) {
	x := fixtureInfo(t)
	b := cfgRequest()
	p, coin, user, e := validateConfigRequest(b)
	if e != nil || p.Host != "mininghashpool.com" || coin != "BTC" || !strings.HasSuffix(user, ".fixture-worker") {
		t.Fatal(e)
	}
	for _, change := range []func(*ConfigRequest){func(x *ConfigRequest) { x.Address = "bad" }, func(x *ConfigRequest) { x.PoolID = "bch-private" }, func(x *ConfigRequest) { x.Worker = "a.b" }, func(x *ConfigRequest) { x.Password = "*****" }} {
		z := b
		change(&z)
		if _, _, _, e := validateConfigRequest(z); e == nil {
			t.Fatal("invalid accepted")
		}
	}
	var state configState
	now := time.Now()
	nonce, _, e := state.issue("test-key", b, x, now)
	if e != nil {
		t.Fatal(e)
	}
	b.Challenge = nonce
	b.Confirm = true
	b.Password = "different"
	if _, e = state.consume("test-key", b, now); e == nil {
		t.Fatal("altered password accepted")
	}
	b.Password = "synthetic-x"
	if _, e = state.consume("test-key", b, now); e == nil {
		t.Fatal("replay accepted")
	}
	b = cfgRequest()
	nonce, _, _ = state.issue("test-key", b, x, now)
	b.Challenge = nonce
	b.Confirm = true
	if _, e = state.consume("test-key", b, now.Add(3*time.Minute)); e == nil {
		t.Fatal("expired accepted")
	}
	b = cfgRequest()
	nonce, _, _ = state.issue("test-key", b, x, now)
	b.Challenge = nonce
	b.Confirm = true
	c, e := state.consume("test-key", b, now)
	if e != nil || c.fingerprint != configFingerprint(x) || strings.Contains(c.digest, b.Password) {
		t.Fatal(e)
	}
	if _, e = state.consume("test-key", b, now); e == nil {
		t.Fatal("one-shot replay")
	}
}
func TestSingleSlotWriteAndReadback(t *testing.T) {
	for _, mode := range []string{"success", "ignored", "auth", "target_changed", "fallback_changed", "cert_changed", "uncertain_response"} {
		t.Run(mode, func(t *testing.T) {
			orig := fixtureInfo(t)
			state := cloneInfo(orig)
			writes := 0
			newUser := "1BoatSLRHtKNngkdXEeobR76b53LETtpyT.fixture-worker"
			b := cfgRequest()
			p, _, _, _ := validateConfigRequest(b)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == "GET" && r.URL.Path == "/api/system/info":
					json.NewEncoder(w).Encode(state)
				case r.Method == "PUT" && r.URL.Path == "/api/system/pools/0":
					writes++
					raw, _ := io.ReadAll(r.Body)
					var fields map[string]json.RawMessage
					if json.Unmarshal(raw, &fields) != nil {
						t.Error("invalid JSON")
					}
					if len(fields) != 13 {
						t.Errorf("unexpected fields %d", len(fields))
					}
					var slot poolSlot
					json.Unmarshal(raw, &slot)
					var password string
					json.Unmarshal(fields["stratumPassword"], &password)
					if password != b.Password || slot.URL != p.Host || slot.Port != p.Port || slot.User != newUser || slot.ID != nil || slot.Difficulty == nil || *slot.Difficulty != 0 || slot.Cert == nil || *slot.Cert != "C" || slot.Extranonce == nil || !*slot.Extranonce || slot.V2Authority == nil || *slot.V2Authority != "" {
						t.Error("bad payload")
					}
					if mode == "auth" {
						w.WriteHeader(401)
						return
					}
					if mode != "ignored" {
						id := 0
						slot.ID = &id
						state.Pools[0] = slot
					}
					if mode == "cert_changed" {
						v := "D"
						state.Pools[0].Cert = &v
					}
					if mode == "fallback_changed" {
						state.Pools[1].Port = 4444
					}
					if mode == "uncertain_response" {
						w.WriteHeader(500)
						return
					}
					fmt.Fprint(w, `{"message":"ok"}`)
				default:
					t.Error("unexpected method/path", r.Method)
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			if mode == "target_changed" {
				state.MAC = "02:00:00:00:00:02"
			}
			permit := consent{fingerprint: configFingerprint(orig), identity: macIdentity(orig.MAC)}
			result, e := applyConfig(context.Background(), server.Client(), server.URL, permit, p, newUser, b.Password)
			switch mode {
			case "target_changed":
				if e == nil || writes != 0 {
					t.Fatal("target changed write")
				}
			case "auth":
				if e == nil || writes != 1 {
					t.Fatal("auth retry")
				}
			case "success", "uncertain_response":
				if e != nil || writes != 1 || result["verified"] != true || result["password_verified"] != false || !sameSlot(orig.Pools[1], state.Pools[1]) {
					t.Fatal("verification failure", e, result)
				}
			case "ignored", "fallback_changed", "cert_changed":
				if e != nil || writes != 1 || result["verified"] != false || result["manual_review"] != true {
					t.Fatal("false confirmation", e, result)
				}
			}
		})
	}
}
func TestConfigAndAutoHTTPGuards(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = ctx
	a := &App{host: "127.0.0.1:1234", token: strings.Repeat("a", 64), discoverLock: make(chan struct{}, 1), probeLock: make(chan struct{}, 1), deviceLock: make(chan struct{}, 4), configLock: make(chan struct{}, 1), stop: cancel}
	run := func(path, token, origin, body string) int {
		r := httptest.NewRequest("POST", "http://127.0.0.1:1234"+path, strings.NewReader(body))
		r.Host = a.host
		r.Header.Set("X-PoolPilot-Token", token)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.handler(w, r)
		return w.Code
	}
	o := "http://" + a.host
	if run("/api/discovery/enable", a.token, o, `{"cidr":"192.168.0.0/16","confirm":true}`) != 400 || run("/api/discovery/enable", a.token, o, `{"cidr":"192.168.1.0/24","confirm":false}`) != 400 || run("/api/discovery/scan", a.token, o, `{}`) != 400 || run("/api/discovery/enable", a.token, "https://evil.test", `{}`) != 403 || run("/api/config/preview", "bad", o, `{}`) != 403 || run("/api/config/apply", a.token, "https://evil.test", `{}`) != 403 {
		t.Fatal("guard failed")
	}
}
