// Package vulndb ships the offline CISA KEV catalog and CVE matching helpers
// for KEV-driven CVE hunting. All operations are deterministic and offline
// unless Sync* is called explicitly.
package vulndb

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

//go:embed data/known_exploited_vulnerabilities.json
var embedded embed.FS

// Entry is one CISA KEV record.
type Entry struct {
	CVE             string `json:"cveID"`
	Vendor          string `json:"vendorProject"`
	Product         string `json:"product"`
	Name            string `json:"vulnerabilityName"`
	DateAdded       string `json:"dateAdded"`
	ShortDesc       string `json:"shortDescription"`
	RequiredAction  string `json:"requiredAction"`
	DueDate         string `json:"dueDate"`
	KnownRansomware string `json:"knownRansomwareCampaignUse"`
}

// Catalog is the parsed KEV catalog plus its metadata.
type Catalog struct {
	Title           string  `json:"title"`
	CatalogVersion  string  `json:"catalogVersion"`
	DateReleased    string  `json:"dateReleased"`
	Count           int     `json:"count"`
	Vulnerabilities []Entry `json:"vulnerabilities"`
}

var loaded *Catalog

// Load parses the embedded catalog once.
func Load() (*Catalog, error) {
	if loaded != nil {
		return loaded, nil
	}
	b, err := embedded.ReadFile("data/known_exploited_vulnerabilities.json")
	if err != nil {
		return nil, err
	}
	var c Catalog
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if len(c.Vulnerabilities) == 0 {
		return nil, errors.New("vulndb: embedded KEV catalog is empty")
	}
	c.Count = len(c.Vulnerabilities)
	loaded = &c
	return loaded, nil
}

var cveRe = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

// Match returns KEV entries relevant to a banner or asset string. Explicit CVE
// identifiers always match; otherwise vendor+product tokens are matched
// case-insensitively and sorted deterministically by CVE id.
func Match(banner string) ([]Entry, error) {
	cat, err := Load()
	if err != nil {
		return nil, err
	}
	low := strings.ToLower(banner)
	direct := map[string]bool{}
	for _, m := range cveRe.FindAllString(banner, -1) {
		direct[strings.ToUpper(m)] = true
	}
	type scored struct {
		e Entry
		s int
	}
	var hits []scored
	for _, e := range cat.Vulnerabilities {
		if direct[strings.ToUpper(e.CVE)] {
			hits = append(hits, scored{e, 10})
			continue
		}
		if len(low) < 4 {
			continue
		}
		vendor, product := strings.ToLower(strings.TrimSpace(e.Vendor)), strings.ToLower(strings.TrimSpace(e.Product))
		if (vendor != "" && strings.Contains(low, vendor)) && (product != "" && strings.Contains(low, product)) {
			hits = append(hits, scored{e, 5})
		}
	}
	// stable deterministic sort: score desc, then CVE asc
	for i := 0; i < len(hits); i++ {
		for j := i + 1; j < len(hits); j++ {
			if hits[j].s > hits[i].s || (hits[j].s == hits[i].s && hits[j].e.CVE < hits[i].e.CVE) {
				hits[i], hits[j] = hits[j], hits[i]
			}
		}
	}
	out := make([]Entry, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.e)
	}
	return out, nil
}

// Version returns catalog metadata pinned in findings.
func Version() map[string]any {
	cat, err := Load()
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	return map[string]any{
		"catalog_version": cat.CatalogVersion,
		"date_released":   cat.DateReleased,
		"count":           len(cat.Vulnerabilities),
		"source":          "cisa-kev-embedded",
	}
}

// SyncResult reports a conditional (ETag-aware) catalog sync.
type SyncResult struct {
	Updated   bool   `json:"updated"`
	ETag      string `json:"etag,omitempty"`
	Count     int    `json:"count"`
	CachePath string `json:"cache_path"`
}

// SyncKEV performs a conditional GET against a KEV feed URL (CISA, NVD or a
// test stub), stores the body in cacheDir and uses If-None-Match so repeated
// calls are cheap. It never writes outside cacheDir.
func SyncKEV(ctx context.Context, feedURL, cacheDir string, client *http.Client) (*SyncResult, error) {
	if strings.TrimSpace(feedURL) == "" || strings.TrimSpace(cacheDir) == "" {
		return nil, errors.New("vulndb: feed URL and cache dir required")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, err
	}
	etagPath := filepath.Join(cacheDir, "kev.etag")
	bodyPath := filepath.Join(cacheDir, "kev.json")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(etagPath); err == nil {
		req.Header.Set("If-None-Match", strings.TrimSpace(string(b)))
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return &SyncResult{Updated: false, ETag: resp.Header.Get("ETag"), CachePath: bodyPath}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vulndb: sync status %d", resp.StatusCode)
	}
	var cat Catalog
	if err := json.NewDecoder(resp.Body).Decode(&cat); err != nil {
		return nil, err
	}
	if len(cat.Vulnerabilities) == 0 {
		return nil, errors.New("vulndb: empty synced catalog")
	}
	b, _ := json.Marshal(&cat)
	if err := os.WriteFile(bodyPath, b, 0o644); err != nil {
		return nil, err
	}
	if et := resp.Header.Get("ETag"); et != "" {
		_ = os.WriteFile(etagPath, []byte(et), 0o644)
	}
	return &SyncResult{Updated: true, ETag: resp.Header.Get("ETag"), Count: len(cat.Vulnerabilities), CachePath: bodyPath}, nil
}
