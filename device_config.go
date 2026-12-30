package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// v2.15.4 exact release source registers HTTP_PUT /api/system/pools/* and
// updates only the selected indexed slot. Its OpenAPI omits the route; see
// https://github.com/bitaxeorg/ESP-Miner/blob/v2.15.4/main/http_server/http_server.c
// GET info fields in system_api_json.c expose all required nonsecret options;
// password is write-only. stratumCert is unmasked in this exact firmware;
// update_pool_nvs replaces the whole slot and defaults omitted cert to empty.
// Preserve the exact inactive TLS certificate string and other fields.
// No unsupported firmware or partial settings fallback.
type poolSlot struct {
	ID            *int     `json:"id,omitempty"`
	Protocol      string   `json:"stratumProtocol"`
	URL           string   `json:"stratumURL"`
	Port          int      `json:"stratumPort"`
	User          string   `json:"stratumUser"`
	Difficulty    *float64 `json:"stratumSuggestedDifficulty"`
	Extranonce    *bool    `json:"stratumExtranonceSubscribe"`
	TLS           *int     `json:"stratumTLS"`
	Cert          *string  `json:"stratumCert"`
	Decode        *bool    `json:"stratumDecodeCoinbase"`
	V2Channel     string   `json:"stratumV2ChannelType"`
	V2Authority   *string  `json:"stratumV2AuthorityPubkey"`
	V2RequireAuth *bool    `json:"stratumV2RequireAuth"`
}
type configInfo struct {
	Firmware  string     `json:"version"`
	AxeOS     string     `json:"axeOSVersion"`
	MAC       string     `json:"macAddr"`
	Primary   *int       `json:"primaryPoolIndex"`
	Secondary *int       `json:"secondaryPoolIndex"`
	Pools     []poolSlot `json:"pools"`
}

var macPattern = regexp.MustCompile(`(?i)^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
var workerPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

func macIdentity(s string) string {
	if !macPattern.MatchString(s) || strings.EqualFold(s, "00:00:00:00:00:00") {
		return ""
	}
	x := sha256.Sum256([]byte(strings.ToLower(s)))
	return hex.EncodeToString(x[:])
}
func preservedPoolString(v *string, max int) bool {
	return v != nil && len(*v) <= max && !strings.ContainsRune(*v, 0) && *v != "*****"
}
func configSupported(x configInfo) bool {
	if x.Firmware != "v2.15.4" || x.AxeOS == "" || x.AxeOS == "Unknown" || macIdentity(x.MAC) == "" || x.Primary == nil || x.Secondary == nil || *x.Primary < 0 || *x.Primary > 7 || *x.Secondary < 0 || *x.Secondary > 7 || *x.Primary == *x.Secondary || len(x.Pools) == 0 || len(x.Pools) > 8 {
		return false
	}
	seen := map[int]bool{}
	found := false
	for _, p := range x.Pools {
		if p.ID == nil || *p.ID < 0 || *p.ID > 7 || seen[*p.ID] {
			return false
		}
		seen[*p.ID] = true
		if *p.ID == *x.Primary {
			found = true
			if p.Protocol != "SV1" || p.TLS == nil || *p.TLS != 0 || p.Difficulty == nil || metric(p.Difficulty, 0, 1e18) == nil || p.Extranonce == nil || p.Decode == nil || !preservedPoolString(p.Cert, 3000) || !preservedPoolString(p.V2Authority, 128) || p.V2RequireAuth == nil || (p.V2Channel != "standard" && p.V2Channel != "extended") || cleanPoolHost(p.URL) == "" || p.Port < 1 || p.Port > 65535 || p.User == "" {
				return false
			}
		}
	}
	return found
}
func chosenSlot(x configInfo) (poolSlot, error) {
	if !configSupported(x) {
		return poolSlot{}, errors.New("config_unsupported")
	}
	for _, p := range x.Pools {
		if *p.ID == *x.Primary {
			return p, nil
		}
	}
	return poolSlot{}, errors.New("config_unsupported")
}
func configFingerprint(x configInfo) string { // no old address/worker/password is returned or stored; hash snapshot only.
	raw, _ := json.Marshal(x)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}
func configClient() *http.Client {
	return &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext, DisableKeepAlives: true}, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
func readConfigInfo(ctx context.Context, c *http.Client, base string) (configInfo, error) {
	var x configInfo
	req, e := http.NewRequestWithContext(ctx, "GET", base+"/api/system/info", nil)
	if e != nil {
		return x, errors.New("device_unreachable")
	}
	res, e := c.Do(req)
	if e != nil {
		return x, errors.New("device_unreachable")
	}
	defer res.Body.Close()
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return x, errors.New("device_auth_required")
	}
	if res.StatusCode != 200 || res.ContentLength > 65536 {
		return x, errors.New("config_unsupported")
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	if e != nil || len(raw) > 65536 || json.Unmarshal(raw, &x) != nil {
		return x, errors.New("config_unsupported")
	}
	if !configSupported(x) {
		return x, errors.New("config_unsupported")
	}
	return x, nil
}
func putSlot(ctx context.Context, c *http.Client, base string, p poolSlot, newPassword string) error {
	if p.ID == nil || *p.ID < 0 || *p.ID > 7 {
		return errors.New("config_unsupported")
	}
	slotID := *p.ID
	p.ID = nil
	body := struct {
		poolSlot
		Password string `json:"stratumPassword"`
	}{p, newPassword}
	raw, e := json.Marshal(body)
	if e != nil {
		return errors.New("invalid_request")
	}
	req, e := http.NewRequestWithContext(ctx, "PUT", fmt.Sprintf("%s/api/system/pools/%d", base, slotID), bytes.NewReader(raw))
	if e != nil {
		return errors.New("invalid_request")
	}
	req.Header.Set("Content-Type", "application/json")
	res, e := c.Do(req)
	if e != nil {
		return errors.New("write_unknown")
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode == 401 || res.StatusCode == 403 {
		return errors.New("device_auth_required")
	}
	if res.StatusCode != 200 {
		return errors.New("write_rejected")
	}
	return nil
}
func poolByID(id string) (Pool, string, bool) {
	for _, p := range pools {
		if p.ID == id && !p.Private && p.Host != "" && p.Port > 0 {
			coin := strings.Split(p.Coin, "/")[0]
			return p, coin, true
		}
	}
	return Pool{}, "", false
}

type ConfigRequest struct {
	IP        string `json:"ip"`
	PoolID    string `json:"pool_id"`
	Address   string `json:"address"`
	Worker    string `json:"worker"`
	Password  string `json:"password"`
	Challenge string `json:"challenge,omitempty"`
	Confirm   bool   `json:"confirm,omitempty"`
}

func validateConfigRequest(b ConfigRequest) (Pool, string, string, error) {
	p, coin, ok := poolByID(b.PoolID)
	if !ok {
		return p, "", "", errors.New("pool_not_available")
	}
	if !validPayout(coin, b.Address) {
		return p, "", "", errors.New("invalid_payout_address")
	}
	if b.Worker != "" && !workerPattern.MatchString(b.Worker) {
		return p, "", "", errors.New("invalid_worker")
	}
	if len(b.Password) < 1 || len(b.Password) > 64 || b.Password == "*****" {
		return p, "", "", errors.New("invalid_password")
	}
	for _, r := range b.Password {
		if r < 33 || r > 126 {
			return p, "", "", errors.New("invalid_password")
		}
	}
	user := b.Address
	if b.Worker != "" {
		user += "." + b.Worker
	}
	return p, coin, user, nil
}

type consent struct {
	digest, fingerprint, identity, ip string
	expiry                            time.Time
}
type configState struct {
	mu      sync.Mutex
	pending map[string]consent
	devices map[string]trackedDevice
}
type trackedDevice struct {
	identity string
	observed time.Time
}

func (s *configState) remember(d Device) {
	if d.identity == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.devices == nil {
		s.devices = map[string]trackedDevice{}
	}
	now := time.Now()
	for ip, v := range s.devices {
		if now.Sub(v.observed) > 10*time.Minute {
			delete(s.devices, ip)
		}
	}
	if len(s.devices) >= 512 {
		if _, ok := s.devices[d.IP]; !ok {
			return
		}
	}
	s.devices[d.IP] = trackedDevice{d.identity, now}
}
func (s *configState) known(ip string, now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.devices[ip]
	if v.identity == "" || now.Sub(v.observed) > 5*time.Minute {
		return ""
	}
	return v.identity
}
func requestDigest(key string, b ConfigRequest) string {
	b.Challenge = ""
	b.Confirm = false
	raw, _ := json.Marshal(b)
	h := hmac.New(sha256.New, []byte(key))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}
func (s *configState) issue(key string, b ConfigRequest, x configInfo, now time.Time) (string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = map[string]consent{}
	}
	for t, c := range s.pending {
		if !now.Before(c.expiry) || c.ip == b.IP {
			delete(s.pending, t)
		}
	}
	if len(s.pending) >= 16 {
		return "", time.Time{}, errors.New("busy")
	}
	raw := make([]byte, 32)
	if _, e := rand.Read(raw); e != nil {
		return "", time.Time{}, errors.New("invalid_request")
	}
	token := hex.EncodeToString(raw)
	expiry := now.Add(2 * time.Minute)
	s.pending[token] = consent{requestDigest(key, b), configFingerprint(x), macIdentity(x.MAC), b.IP, expiry}
	return token, expiry, nil
}
func (s *configState) consume(key string, b ConfigRequest, now time.Time) (consent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.pending[b.Challenge]
	if !ok || !b.Confirm {
		return consent{}, errors.New("confirmation_required")
	}
	delete(s.pending, b.Challenge)
	if !now.Before(c.expiry) {
		return consent{}, errors.New("preview_expired")
	}
	if !hmac.Equal([]byte(c.digest), []byte(requestDigest(key, b))) {
		return consent{}, errors.New("preview_changed")
	}
	return c, nil
}
func sameSlot(a, b poolSlot) bool {
	ar, _ := json.Marshal(a)
	br, _ := json.Marshal(b)
	return bytes.Equal(ar, br)
}
func verifyReadback(before, after configInfo, expected poolSlot) bool {
	if !configSupported(after) || macIdentity(after.MAC) != macIdentity(before.MAC) || *after.Primary != *before.Primary || *after.Secondary != *before.Secondary || len(after.Pools) != len(before.Pools) {
		return false
	}
	for _, old := range before.Pools {
		found := false
		for _, new := range after.Pools {
			if *new.ID != *old.ID {
				continue
			}
			found = true
			if *new.ID == *expected.ID {
				if cleanPoolHost(new.URL) != cleanPoolHost(expected.URL) {
					return false
				}
				new.URL = expected.URL
				if !sameSlot(new, expected) {
					return false
				}
			} else if !sameSlot(old, new) {
				return false
			}
			break
		}
		if !found {
			return false
		}
	}
	return true
}
func applyConfig(ctx context.Context, c *http.Client, base string, permit consent, p Pool, user, password string) (map[string]any, error) {
	before, e := readConfigInfo(ctx, c, base)
	if e != nil {
		return nil, e
	}
	if permit.identity != macIdentity(before.MAC) || permit.fingerprint != configFingerprint(before) {
		return nil, errors.New("device_changed")
	}
	slot, e := chosenSlot(before)
	if e != nil {
		return nil, e
	}
	slot.URL = p.Host
	slot.Port = p.Port
	slot.User = user
	writeErr := putSlot(ctx, c, base, slot, password)
	if writeErr != nil && writeErr.Error() == "device_auth_required" {
		return nil, writeErr
	} // one attempt only, never automatic retry/rollback old password.
	after, e := readConfigInfo(ctx, c, base)
	verified := e == nil && verifyReadback(before, after, slot)
	if !verified {
		return map[string]any{"verified": false, "password_verified": false, "status": "readback_unknown", "manual_review": true}, nil
	}
	status := "verified"
	if writeErr != nil {
		status = "verified_after_uncertain_response"
	}
	return map[string]any{"verified": true, "password_verified": false, "status": status, "manual_review": false}, nil
}
func (a *App) configEndpoint(w http.ResponseWriter, r *http.Request, apply bool) {
	var b ConfigRequest
	if !readBody(w, r, &b) {
		return
	}
	p, coin, user, e := validateConfigRequest(b)
	if e != nil {
		fail(w, 400, e.Error())
		return
	}
	ip, e := allowedIP(b.IP, localLANs())
	if e != nil {
		fail(w, 400, e.Error())
		return
	}
	if !lock(a.configLock) {
		fail(w, 429, "busy")
		return
	}
	defer func() { <-a.configLock }()
	if !lock(a.discoverLock) {
		fail(w, 429, "busy")
		return
	}
	defer func() { <-a.discoverLock }()
	base := "http://" + ip.String()
	client := configClient()
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(r.Context(), 13*time.Second)
	defer cancel()
	if apply {
		permit, e := a.configs.consume(a.token, b, time.Now())
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		result, e := applyConfig(ctx, client, base, permit, p, user, b.Password)
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		writeJSON(w, 200, result)
		return
	}
	if b.Challenge != "" || b.Confirm {
		fail(w, 400, "invalid_request")
		return
	}
	known := a.configs.known(ip.String(), time.Now())
	if known == "" {
		fail(w, 409, "device_not_tracked")
		return
	}
	x, e := readConfigInfo(ctx, client, base)
	if e != nil {
		fail(w, 409, e.Error())
		return
	}
	if macIdentity(x.MAC) != known {
		fail(w, 409, "device_changed")
		return
	}
	tok, expires, e := a.configs.issue(a.token, b, x, time.Now())
	if e != nil {
		fail(w, 429, e.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"challenge": tok, "expires_at": expires.Unix(), "device_ip": b.IP, "firmware": x.Firmware, "slot": *x.Primary, "pool_name": p.Name, "host": p.Host, "port": p.Port, "payout_coin": coin, "payout_user": user, "password_masked": "••••••", "merged": strings.Contains(p.Coin, "/"), "password_verified": false})
}
