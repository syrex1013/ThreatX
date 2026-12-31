package server

import (
	"context"
	"net"
	"sort"
	"strconv"
	"syscall"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Mullvad (wireproxy sidecar) settings. The sidecar runs wireproxy with a
// config bind-mounted from the stack's ./mullvad directory; the threatx
// container mounts that directory at /app/mullvad so a rewritten config is
// picked up by the sidecar's watcher, which restarts wireproxy on checksum change.
const (
	mullvadDefaultConfigPath = "/app/mullvad/wireproxy.conf"
	mullvadDefaultProxyURL   = "http://mullvad-proxy:8888"
	mullvadRelayListURL      = "https://api.mullvad.net/www/relays/all/"
	mullvadProbeURL          = "https://am.i.mullvad.net/json"

	settingMullvadServer     = "mullvad_server"
	settingMullvadPrevGlobal = "mullvad_prev_global_proxy"
	settingMullvadLastUsed   = "mullvad_last_used"
	settingMullvadLastUsedAt = "mullvad_last_used_at"

	mullvadServerCacheTTL = 10 * time.Minute
	mullvadProbeCacheTTL  = 20 * time.Second
	mullvadHTTPTimeout    = 10 * time.Second
	mullvadProbeTimeout   = 6 * time.Second
)

func mullvadConfigPath() string {
	if v := strings.TrimSpace(os.Getenv("THREATX_MULLVAD_CONFIG")); v != "" {
		return v
	}
	return mullvadDefaultConfigPath
}

func mullvadProxyURL() string {
	if v := strings.TrimSpace(os.Getenv("THREATX_MULLVAD_PROXY")); v != "" {
		return v
	}
	return mullvadDefaultProxyURL
}

// mullvadRelay is the compact relay record returned to the UI.
type mullvadRelay struct {
	Hostname  string `json:"hostname"`
	Country   string `json:"country"`
	CountryCd string `json:"country_code"`
	City      string `json:"city"`
	CityCd    string `json:"city_code"`
	Owned     bool   `json:"owned"`
	IPv4      string `json:"ipv4"`
	PublicKey string `json:"-"`
	Endpoint  string `json:"endpoint"`
}

type mullvadRelayList struct {
	Hostname      string `json:"hostname"`
	CountryCode   string `json:"country_code"`
	CountryName   string `json:"country_name"`
	CityCode      string `json:"city_code"`
	CityName      string `json:"city_name"`
	Fqdn          string `json:"fqdn"`
	Active        bool   `json:"active"`
	Owned         bool   `json:"owned"`
	Provider      string `json:"provider"`
	IPv4AddrIn    string `json:"ipv4_addr_in"`
	IPv6AddrIn    string `json:"ipv6_addr_in"`
	NetworkPortSp int    `json:"network_port_speed"`
	Type          string `json:"type"`
	PublicKey     string `json:"pubkey"`
	MultihopPort  int    `json:"multihop_port"`
}

type mullvadProbeResult struct {
	OK            bool   `json:"ok"`
	CheckedAt     string `json:"checked_at,omitempty"`
	ExitIP        string `json:"exit_ip,omitempty"`
	Country       string `json:"country,omitempty"`
	City          string `json:"city,omitempty"`
	MullvadExit   bool   `json:"mullvad_exit,omitempty"`
	ExitHostname  string `json:"exit_hostname,omitempty"`
	LatencyMS     int64  `json:"latency_ms,omitempty"`
	Error         string `json:"error,omitempty"`
}

type mullvadStatus struct {
	Configured    bool               `json:"configured"`
	ConfigPath    string             `json:"config_path"`
	ProxyURL      string             `json:"proxy_url"`
	GlobalEnabled bool               `json:"global_proxy"`
	Server        *mullvadRelay      `json:"server,omitempty"`
	Endpoint      string             `json:"endpoint,omitempty"`
	InterfaceAddr string             `json:"interface_address,omitempty"`
	LastUsedHost  string             `json:"last_used_host,omitempty"`
	LastUsedAt    string             `json:"last_used_at,omitempty"`
	Live          mullvadProbeResult `json:"live"`
	Error         string             `json:"error,omitempty"`
}

// mullvadFastestResult is one candidate from the latency probe.
type mullvadFastestResult struct {
	Hostname  string `json:"hostname"`
	Country   string `json:"country"`
	CountryCd string `json:"country_code"`
	City      string `json:"city"`
	LatencyMS int64  `json:"latency_ms"`
	Owned     bool   `json:"owned"`
	IPv4      string `json:"ipv4"`
	Endpoint  string `json:"endpoint"`
}

var (
	mullvadMu         sync.Mutex
	mullvadCache      []mullvadRelay
	mullvadCacheAt    time.Time
	mullvadCacheErr   string
	mullvadProbeCache mullvadProbeResult
	mullvadProbeAt    time.Time
	mullvadLatency    = map[string]latencySample{}
)

type latencySample struct {
	ms   int64
	at   time.Time
	ok   bool
}

const (
	mullvadLatencyTTL   = 10 * time.Minute
	mullvadLatencyProbe = 1500 * time.Millisecond
	mullvadLatencyMax   = 24
)

// probeRelayLatency measures round-trip reachability to a relay with a TCP
// connect. An immediate RST (connection refused) is still a valid RTT sample:
// the relay host answered, which is all this ordering needs. Only a timeout
// means unreachable.
func probeRelayLatency(ctx context.Context, host string) (int64, bool) {
	return probeRelayLatencyOn(ctx, host, "443")
}

func probeRelayLatencyOn(ctx context.Context, host, port string) (int64, bool) {
	if strings.TrimSpace(host) == "" {
		return 0, false
	}
	start := time.Now()
	d := net.Dialer{Timeout: mullvadLatencyProbe}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	ms := time.Since(start).Milliseconds()
	if conn != nil {
		conn.Close()
		return ms, true
	}
	if err != nil && (errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET)) {
		return ms, true
	}
	return ms, false
}

// cachedRelayLatency returns a recent sample or measures one.
func cachedRelayLatency(ctx context.Context, ipv4 string) (int64, bool) {
	mullvadMu.Lock()
	s, ok := mullvadLatency[ipv4]
	mullvadMu.Unlock()
	if ok && time.Since(s.at) < mullvadLatencyTTL {
		return s.ms, s.ok
	}
	ms, up := probeRelayLatency(ctx, ipv4)
	mullvadMu.Lock()
	mullvadLatency[ipv4] = latencySample{ms: ms, at: time.Now(), ok: up}
	mullvadMu.Unlock()
	return ms, up
}

// fastestMullvadRelays measures a bounded candidate set in parallel and
// returns the reachable relays sorted by latency (fastest first). countryCd,
// when set, filters candidates by two-letter country code.
func fastestMullvadRelays(ctx context.Context, relays []mullvadRelay, countryCd string, limit int) []mullvadFastestResult {
	if limit <= 0 || limit > mullvadLatencyMax {
		limit = mullvadLatencyMax
	}
	want := strings.ToUpper(strings.TrimSpace(countryCd))
	cands := make([]mullvadRelay, 0, limit)
	// Prefer owned, higher port-speed relays first so the candidate cap is
	// spent on the relays that are actually good choices.
	sorted := make([]mullvadRelay, 0, len(relays))
	for _, r := range relays {
		if want != "" && !strings.EqualFold(r.CountryCd, want) {
			continue
		}
		if r.IPv4 == "" {
			continue
		}
		sorted = append(sorted, r)
	}
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Owned && !sorted[j].Owned })
	if len(sorted) > limit {
		sorted = sorted[:limit]
	}
	cands = sorted
	results := make([]mullvadFastestResult, len(cands))
	var wg sync.WaitGroup
	for i, r := range cands {
		wg.Add(1)
		go func(i int, r mullvadRelay) {
			defer wg.Done()
			ms, up := cachedRelayLatency(ctx, r.IPv4)
			if !up {
				return
			}
			results[i] = mullvadFastestResult{
				Hostname: r.Hostname, Country: r.Country, CountryCd: r.CountryCd, City: r.City,
				LatencyMS: ms, Owned: r.Owned, IPv4: r.IPv4, Endpoint: r.Endpoint,
			}
		}(i, r)
	}
	wg.Wait()
	out := make([]mullvadFastestResult, 0, len(results))
	for _, r := range results {
		if r.Hostname != "" {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LatencyMS < out[j].LatencyMS })
	return out
}

// fetchMullvadRelays downloads and filters the Mullvad relay list (wireguard,
// active). Served from a 10-minute cache; one failed refresh does not drop the
// previous cache.
func fetchMullvadRelays(ctx context.Context) ([]mullvadRelay, string) {
	mullvadMu.Lock()
	if len(mullvadCache) > 0 && time.Since(mullvadCacheAt) < mullvadServerCacheTTL {
		c, e := mullvadCache, mullvadCacheErr
		mullvadMu.Unlock()
		return c, e
	}
	mullvadMu.Unlock()

	reqCtx, cancel := context.WithTimeout(ctx, mullvadHTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, mullvadRelayListURL, nil)
	if err != nil {
		return mullvadCachedRelays(err.Error())
	}
	resp, err := mullvadHTTPClient().Do(req)
	if err != nil {
		return mullvadCachedRelays("fetch relay list: " + err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return mullvadCachedRelays(fmt.Sprintf("fetch relay list: status %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return mullvadCachedRelays("read relay list: " + err.Error())
	}
	out, perr := parseMullvadRelays(body)
	if perr != nil {
		return mullvadCachedRelays(perr.Error())
	}
	mullvadMu.Lock()
	mullvadCache, mullvadCacheAt, mullvadCacheErr = out, time.Now(), ""
	mullvadMu.Unlock()
	return out, ""
}

// parseMullvadRelays decodes the raw Mullvad relay-list JSON and keeps the
// active wireguard relays with their endpoint. Exported to tests via the
// package-internal helper.
func parseMullvadRelays(body []byte) ([]mullvadRelay, error) {
	var raw []mullvadRelayList
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("parse relay list: %w", err)
	}
	out := make([]mullvadRelay, 0, len(raw))
	for _, r := range raw {
		if strings.ToLower(r.Type) != "wireguard" || !r.Active || r.Hostname == "" {
			continue
		}
		out = append(out, mullvadRelay{
			Hostname:  r.Hostname,
			Country:   r.CountryName,
			CountryCd: r.CountryCode,
			City:      r.CityName,
			CityCd:    r.CityCode,
			Owned:     r.Owned,
			IPv4:      r.IPv4AddrIn,
			PublicKey: r.PublicKey,
			Endpoint:  netEndpoint(r.IPv4AddrIn),
		})
	}
	if len(out) == 0 {
		return nil, errors.New("relay list contained no active wireguard relays")
	}
	return out, nil
}

func mullvadCachedRelays(errMsg string) ([]mullvadRelay, string) {
	mullvadMu.Lock()
	defer mullvadMu.Unlock()
	mullvadCacheErr = errMsg
	if len(mullvadCache) > 0 {
		return mullvadCache, errMsg
	}
	return nil, errMsg
}

// netEndpoint renders the wireguard endpoint "ipv4:51820" for a relay. The
// Mullvad relay list's multihop_port is the entry port for multihop (a different
// feature); a regular WireGuard peer always listens on 51820.
func netEndpoint(ipv4 string) string {
	if strings.TrimSpace(ipv4) == "" {
		return ""
	}
	return ipv4 + ":51820"
}

func mullvadHTTPClient() *http.Client {
	return &http.Client{Timeout: mullvadHTTPTimeout}
}

// parseWireproxyPeer extracts the [Peer] PublicKey/Endpoint and the [Interface]
// Address from a wireproxy config.
func parseWireproxyPeer(conf string) (publicKey, endpoint, ifaceAddr string) {
	section := ""
	for _, line := range strings.Split(conf, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section = strings.ToLower(strings.Trim(t, "[]"))
			continue
		}
		key, val, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(key))
		v := strings.TrimSpace(val)
		switch section {
		case "peer":
			switch k {
			case "publickey":
				publicKey = v
			case "endpoint":
				endpoint = v
			}
		case "interface":
			if k == "address" {
				ifaceAddr = v
			}
		}
	}
	return
}

// rewriteWireproxyPeer replaces the [Peer] PublicKey and Endpoint values and
// leaves everything else untouched. Returns an error when there is no [Peer]
// section to edit.
func rewriteWireproxyPeer(conf, publicKey, endpoint string) (string, error) {
	lines := strings.Split(conf, "\n")
	section := ""
	peerLine := -1
	pkLine, epLine := -1, -1
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section = strings.ToLower(strings.Trim(t, "[]"))
			if section == "peer" && peerLine == -1 {
				peerLine = i
			}
			continue
		}
		if section != "peer" {
			continue
		}
		if k, _, ok := strings.Cut(t, "="); ok {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "publickey":
				pkLine = i
			case "endpoint":
				epLine = i
			}
		}
	}
	if peerLine == -1 {
		return "", errors.New("wireproxy config has no [Peer] section")
	}
	if pkLine == -1 || epLine == -1 {
		insert := []string{}
		if pkLine == -1 {
			insert = append(insert, "PublicKey = "+publicKey)
		}
		if epLine == -1 {
			insert = append(insert, "Endpoint = "+endpoint)
		}
		lines = append(lines[:peerLine+1], append(insert, lines[peerLine+1:]...)...)
		return strings.Join(lines, "\n"), nil
	}
	lines[pkLine] = "PublicKey = " + publicKey
	lines[epLine] = "Endpoint = " + endpoint
	return strings.Join(lines, "\n"), nil
}

// writeMullvadConfig atomically replaces the wireproxy config (temp file in the
// same directory + rename), so the sidecar watcher never sees a partial write.
func writeMullvadConfig(path, content string) error {
	dir := path[:strings.LastIndex(path, "/")]
	if dir == "" {
		dir = "."
	}
	if fi, err := os.Stat(path); err == nil {
		// Keep the original file mode (commonly 0600).
		tmp, terr := os.CreateTemp(dir, ".wireproxy-*.tmp")
		if terr != nil {
			return terr
		}
		tmpPath := tmp.Name()
		if _, werr := tmp.WriteString(content); werr != nil {
			tmp.Close()
			os.Remove(tmpPath)
			return werr
		}
		tmp.Close()
		_ = os.Chmod(tmpPath, fi.Mode())
		if rerr := os.Rename(tmpPath, path); rerr != nil {
			os.Remove(tmpPath)
			return rerr
		}
		return nil
	}
	tmp, err := os.CreateTemp(dir, ".wireproxy-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	tmp.Close()
	_ = os.Chmod(tmpPath, 0o600)
	return os.Rename(tmpPath, path)
}

// mullvadRelayForEndpoint finds the relay whose endpoint/ipv4 matches the config
// endpoint (host part only).
func mullvadRelayForEndpoint(relays []mullvadRelay, endpoint string) *mullvadRelay {
	host := endpoint
	if h, _, err := netSplitHostPort(endpoint); err == nil {
		host = h
	}
	for i := range relays {
		if relays[i].IPv4 != "" && relays[i].IPv4 == host {
			return &relays[i]
		}
		if relays[i].Hostname == host {
			return &relays[i]
		}
	}
	return nil
}

func netSplitHostPort(ep string) (string, string, error) {
	h, p, err := splitHostPort(ep)
	return h, p, err
}

// splitHostPort is a tiny wrapper so the file avoids importing net just for this.
func splitHostPort(ep string) (string, string, error) {
	ep = strings.TrimSpace(ep)
	i := strings.LastIndex(ep, ":")
	if i <= 0 || i == len(ep)-1 {
		return "", "", fmt.Errorf("no port in %q", ep)
	}
	return strings.Trim(ep[:i], "[]"), ep[i+1:], nil
}

// probeMullvad runs the live check through the mullvad proxy and caches the
// result for a few seconds (the navbar pill polls every ~20s).
func probeMullvad(ctx context.Context, proxyURL string) mullvadProbeResult {
	mullvadMu.Lock()
	if time.Since(mullvadProbeAt) < mullvadProbeCacheTTL && (mullvadProbeCache.OK || mullvadProbeCache.Error != "") {
		c := mullvadProbeCache
		mullvadMu.Unlock()
		return c
	}
	mullvadMu.Unlock()

	res := mullvadProbeResult{CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	pu, err := url.Parse(proxyURL)
	if err != nil || pu.Host == "" {
		res.Error = "invalid mullvad proxy url"
		return res
	}
	tr := &http.Transport{Proxy: http.ProxyURL(pu)}
	client := &http.Client{Transport: tr, Timeout: mullvadProbeTimeout}
	pctx, cancel := context.WithTimeout(ctx, mullvadProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, mullvadProbeURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
	} else {
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			res.Error = fmt.Sprintf("probe status %d", resp.StatusCode)
		} else {
			var p struct {
				IP                       string `json:"ip"`
				Country                  string `json:"country"`
				City                     string `json:"city"`
				MullvadExitIP            bool   `json:"mullvad_exit_ip"`
				MullvadExitIPHostname    string `json:"mullvad_exit_ip_hostname"`
			}
			if jerr := json.Unmarshal(body, &p); jerr != nil {
				res.Error = "probe parse: " + jerr.Error()
			} else {
				res.OK = true
				res.ExitIP = p.IP
				res.Country = p.Country
				res.City = p.City
				res.MullvadExit = p.MullvadExitIP
				res.ExitHostname = p.MullvadExitIPHostname
				res.LatencyMS = time.Since(start).Milliseconds()
			}
		}
	}
	mullvadMu.Lock()
	mullvadProbeCache, mullvadProbeAt = res, time.Now()
	mullvadMu.Unlock()
	return res
}

// mullvadStatusFor builds the status payload for the API and the navbar pill.
func (s *Server) mullvadStatusFor(ctx context.Context) mullvadStatus {
	st := mullvadStatus{
		ConfigPath: mullvadConfigPath(),
		ProxyURL:   mullvadProxyURL(),
	}
	if s.m != nil {
		st.GlobalEnabled = strings.EqualFold(strings.TrimSpace(s.m.GlobalProxy()), strings.TrimSpace(st.ProxyURL))
		if s.m.pg != nil {
			st.LastUsedHost, _, _ = s.m.pg.GetSetting(settingMullvadLastUsed)
			st.LastUsedAt, _, _ = s.m.pg.GetSetting(settingMullvadLastUsedAt)
		}
	}
	raw, err := os.ReadFile(st.ConfigPath)
	if err != nil {
		st.Error = "wireproxy config not readable: " + err.Error()
		st.Live = probeMullvad(ctx, st.ProxyURL)
		return st
	}
	st.Configured = true
	pk, ep, addr := parseWireproxyPeer(string(raw))
	st.Endpoint, st.InterfaceAddr = ep, addr
	_ = pk
	if relays, _ := fetchMullvadRelays(ctx); len(relays) > 0 {
		st.Server = mullvadRelayForEndpoint(relays, ep)
	}
	st.Live = probeMullvad(ctx, st.ProxyURL)
	return st
}

func (s *Server) mullvadServers(w http.ResponseWriter, r *http.Request) {
	relays, errMsg := fetchMullvadRelays(r.Context())
	lastUsed := ""
	if s.m != nil && s.m.pg != nil {
		lastUsed, _, _ = s.m.pg.GetSetting(settingMullvadLastUsed)
	}
	type item struct {
		Hostname  string `json:"hostname"`
		Country   string `json:"country"`
		CountryCd string `json:"country_code"`
		City      string `json:"city"`
		CityCd    string `json:"city_code"`
		Owned     bool   `json:"owned"`
		IPv4      string `json:"ipv4"`
		Endpoint  string `json:"endpoint"`
		LastUsed  bool   `json:"last_used"`
	}
	items := make([]item, 0, len(relays))
	for _, r := range relays {
		items = append(items, item{r.Hostname, r.Country, r.CountryCd, r.City, r.CityCd, r.Owned, r.IPv4, r.Endpoint, lastUsed != "" && r.Hostname == lastUsed})
	}
	writeJSON(w, 200, map[string]any{
		"servers":    items,
		"count":      len(items),
		"error":      errMsg,
		"fetched_at": time.Now().UTC().Format(time.RFC3339),
	})
}

// mullvadFastest measures a bounded candidate set and returns them sorted by
// latency. Optional query params: country=SE, limit=10.
func (s *Server) mullvadFastest(w http.ResponseWriter, r *http.Request) {
	relays, errMsg := fetchMullvadRelays(r.Context())
	limit := mullvadLatencyMax
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	out := fastestMullvadRelays(r.Context(), relays, r.URL.Query().Get("country"), limit)
	writeJSON(w, 200, map[string]any{
		"servers": out,
		"count":   len(out),
		"error":   errMsg,
	})
}

func (s *Server) mullvadStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.mullvadStatusFor(r.Context()))
}

func (s *Server) mullvadSetServer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hostname string `json:"hostname"`
	}
	if err := decode(w, r, &req); err != nil {
		return
	}
	req.Hostname = strings.TrimSpace(req.Hostname)
	if req.Hostname == "" {
		writeErr(w, 400, "hostname is required")
		return
	}
	relays, errMsg := fetchMullvadRelays(r.Context())
	if len(relays) == 0 {
		writeErr(w, 503, "relay list unavailable: "+errMsg)
		return
	}
	var chosen *mullvadRelay
	for i := range relays {
		if relays[i].Hostname == req.Hostname {
			chosen = &relays[i]
			break
		}
	}
	if chosen == nil {
		writeErr(w, 404, "unknown relay hostname")
		return
	}
	if chosen.PublicKey == "" || chosen.IPv4 == "" {
		writeErr(w, 400, "relay has no wireguard public key or ipv4 address")
		return
	}
	path := mullvadConfigPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		writeErr(w, 500, "read wireproxy config: "+err.Error())
		return
	}
	updated, err := rewriteWireproxyPeer(string(raw), chosen.PublicKey, chosen.Endpoint)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := writeMullvadConfig(path, updated); err != nil {
		writeErr(w, 500, "write wireproxy config: "+err.Error())
		return
	}
	if s.m != nil && s.m.pg != nil {
		_ = s.m.pg.SetSetting(settingMullvadServer, chosen.Hostname)
		_ = s.m.pg.SetSetting(settingMullvadLastUsed, chosen.Hostname)
		_ = s.m.pg.SetSetting(settingMullvadLastUsedAt, time.Now().UTC().Format(time.RFC3339))
	}
	// A server change invalidates the cached probe.
	mullvadMu.Lock()
	mullvadProbeAt = time.Time{}
	mullvadMu.Unlock()
	writeJSON(w, 200, s.mullvadStatusFor(r.Context()))
}

func (s *Server) mullvadSetEnabled(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(w, r, &req); err != nil {
		return
	}
	if s.m == nil {
		writeErr(w, 503, "server not ready")
		return
	}
	proxyURL := mullvadProxyURL()
	if req.Enabled {
		cur := strings.TrimSpace(s.m.GlobalProxy())
		if cur != "" && !strings.EqualFold(cur, proxyURL) && s.m.pg != nil {
			_ = s.m.pg.SetSetting(settingMullvadPrevGlobal, cur)
		}
		if err := s.m.SetGlobalProxy(proxyURL); err != nil {
			writeErr(w, 400, "set global proxy: "+err.Error())
			return
		}
	} else {
		prev := ""
		if s.m.pg != nil {
			prev, _, _ = s.m.pg.GetSetting(settingMullvadPrevGlobal)
		}
		if err := s.m.SetGlobalProxy(strings.TrimSpace(prev)); err != nil {
			writeErr(w, 400, "restore global proxy: "+err.Error())
			return
		}
	}
	mullvadMu.Lock()
	mullvadProbeAt = time.Time{}
	mullvadMu.Unlock()
	writeJSON(w, 200, s.mullvadStatusFor(r.Context()))
}

// registerMullvadRoutes registers the Mullvad relay/proxy endpoints.
func (s *Server) registerMullvadRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/mullvad/servers", s.mullvadServers)
	mux.HandleFunc("GET /api/mullvad/status", s.mullvadStatus)
	mux.HandleFunc("GET /api/mullvad/fastest", s.mullvadFastest)
	mux.HandleFunc("PUT /api/mullvad/server", s.mullvadSetServer)
	mux.HandleFunc("PUT /api/mullvad/enabled", s.mullvadSetEnabled)
}
