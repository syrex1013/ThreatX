// Package ingest pulls bulk assets from FOFA queries for operator preview and
// approved import. API keys are sent only in the HTTP query string and are
// redacted from errors and returned records.
package ingest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// FOFAConfig configures a FOFA client. Endpoint may be overridden for tests.
type FOFAConfig struct {
	Endpoint  string `json:"-"`
	Email     string `json:"email"`
	Key       string `json:"-"`
	PageSize  int    `json:"page_size"`
	MaxPages  int    `json:"max_pages"`
	RateDelay time.Duration
	Client    *http.Client
}

// FOFAAsset is one normalized FOFA record.
type FOFAAsset struct {
	Host   string `json:"host"`
	IP     string `json:"ip"`
	Port   string `json:"port"`
	Domain string `json:"domain,omitempty"`
	Title  string `json:"title,omitempty"`
	Server string `json:"server,omitempty"`
	URL    string `json:"url,omitempty"`
}

// Preview is a bounded query result with approval state (never auto-imported).
type Preview struct {
	Query     string     `json:"query"`
	Total     int        `json:"total"`
	Assets    []FOFAAsset `json:"assets"`
	Approved  bool       `json:"approved"`
}

// Query runs a bounded FOFA search. It never mutates state; callers must
// present Approval before Import.
func Query(ctx context.Context, cfg FOFAConfig, query string) (*Preview, error) {
	if strings.TrimSpace(cfg.Key) == "" {
		return nil, errors.New("fofa: operator API key required")
	}
	if strings.TrimSpace(query) == "" {
		return nil, errors.New("fofa: query required")
	}
	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = "https://fofa.info/api/v1/search/all"
	}
	pageSize := cfg.PageSize
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 20
	}
	maxPages := cfg.MaxPages
	if maxPages <= 0 || maxPages > 10 {
		maxPages = 1
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	prev := &Preview{Query: query}
	for page := 1; page <= maxPages; page++ {
		if page > 1 && cfg.RateDelay > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(cfg.RateDelay):
			}
		}
		q := url.Values{}
		q.Set("email", cfg.Email)
		q.Set("key", cfg.Key)
		q.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(query)))
		q.Set("size", fmt.Sprintf("%d", pageSize))
		q.Set("page", fmt.Sprintf("%d", page))
		q.Set("fields", "host,ip,port,domain,title,server")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+q.Encode(), nil)
		if err != nil {
			return nil, redactKey(err, cfg.Key)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, redactKey(err, cfg.Key)
		}
		var body struct {
			Error   bool            `json:"error"`
			ErrMsg  string          `json:"errmsg"`
			Size    int             `json:"size"`
			Results [][]interface{} `json:"results"`
		}
		decErr := json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if decErr != nil {
			return nil, fmt.Errorf("fofa: decode response: %w", redactKey(decErr, cfg.Key))
		}
		if resp.StatusCode != 200 || body.Error {
			return nil, fmt.Errorf("fofa: query failed: %s", redactKey(fmt.Errorf("%s", body.ErrMsg), cfg.Key))
		}
		prev.Total = body.Size
		for _, row := range body.Results {
			prev.Assets = append(prev.Assets, rowToAsset(row))
		}
		if len(prev.Assets) >= prev.Total || len(body.Results) == 0 {
			break
		}
	}
	return prev, nil
}

func rowToAsset(row []interface{}) FOFAAsset {
	s := func(i int) string {
		if i < len(row) {
			return strings.TrimSpace(fmt.Sprint(row[i]))
		}
		return ""
	}
	a := FOFAAsset{Host: s(0), IP: s(1), Port: s(2), Domain: s(3), Title: s(4), Server: s(5)}
	if a.Host != "" && !strings.Contains(a.Host, "://") && a.Port != "" {
		a.URL = "http://" + a.Host + ":" + a.Port
	}
	return a
}

func redactKey(err error, key string) error {
	if err == nil || key == "" {
		return err
	}
	msg := strings.ReplaceAll(err.Error(), url.QueryEscape(key), "[redacted]")
	msg = strings.ReplaceAll(msg, key, "[redacted]")
	return errors.New(msg)
}

// Approve marks a preview as explicitly approved for import. Only approved
// previews may be imported into assets.
func Approve(p *Preview) { p.Approved = true }
