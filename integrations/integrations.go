// Package integrations pushes findings to external issue trackers and chat
// webhooks (GitHub Issues, Jira, Slack, generic webhook) and syncs their state.
package integrations

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Config is the union of fields supported by the integration kinds.
type Config struct {
	WebhookURL string `json:"webhook_url,omitempty"`
	Token      string `json:"token,omitempty"`
	Repo       string `json:"repo,omitempty"` // owner/repo for github
	APIBase    string `json:"api_base,omitempty"`
	BaseURL    string `json:"base_url,omitempty"` // jira base
	Email      string `json:"email,omitempty"`    // jira user
	Project    string `json:"project,omitempty"`  // jira project key
	IssueType  string `json:"issue_type,omitempty"`
}

// Issue is the payload to push.
type Issue struct {
	FindingID int64  `json:"finding_id"`
	Title     string `json:"title"`
	Body      string `json:"body"`
	Severity  string `json:"severity,omitempty"`
	Status    string `json:"status,omitempty"`
	URL       string `json:"url,omitempty"`
}

// Result is the external reference created or updated.
type Result struct {
	ExternalID string `json:"external_id"`
	URL        string `json:"url"`
	State      string `json:"state"`
}

func doJSON(ctx context.Context, client *http.Client, method, url string, headers map[string]string, body any) ([]byte, int, error) {
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, r)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "ThreatX-Integrations/1.0")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return raw, resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return raw, resp.StatusCode, nil
}

// Push creates an external issue/message and returns its reference.
func Push(ctx context.Context, kind string, cfg Config, issue Issue, client *http.Client) (Result, error) {
	switch strings.ToLower(kind) {
	case "github":
		if cfg.Token == "" || !strings.Contains(cfg.Repo, "/") {
			return Result{}, errors.New("github integration needs token and repo (owner/name)")
		}
		base := strings.TrimRight(cfg.APIBase, "/")
		if base == "" {
			base = "https://api.github.com"
		}
		body := map[string]any{"title": issue.Title, "body": issue.Body, "labels": issueLabels(issue.Severity)}
		raw, _, err := doJSON(ctx, client, http.MethodPost, base+"/repos/"+cfg.Repo+"/issues",
			map[string]string{"Authorization": "Bearer " + cfg.Token, "Accept": "application/vnd.github+json"}, body)
		if err != nil {
			return Result{}, err
		}
		var out struct {
			Number  int64  `json:"number"`
			HTMLURL string `json:"html_url"`
			State   string `json:"state"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return Result{}, err
		}
		return Result{ExternalID: fmt.Sprintf("%d", out.Number), URL: out.HTMLURL, State: out.State}, nil
	case "jira":
		if cfg.BaseURL == "" || cfg.Email == "" || cfg.Token == "" || cfg.Project == "" {
			return Result{}, errors.New("jira integration needs base_url, email, token and project")
		}
		itype := cfg.IssueType
		if itype == "" {
			itype = "Bug"
		}
		body := map[string]any{
			"fields": map[string]any{
				"project":     map[string]any{"key": cfg.Project},
				"summary":     issue.Title,
				"description": issue.Body,
				"issuetype":   map[string]any{"name": itype},
			},
		}
		auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.Email+":"+cfg.Token))
		base := strings.TrimRight(cfg.BaseURL, "/")
		raw, _, err := doJSON(ctx, client, http.MethodPost, base+"/rest/api/2/issue",
			map[string]string{"Authorization": auth, "Accept": "application/json"}, body)
		if err != nil {
			return Result{}, err
		}
		var out struct {
			Key  string `json:"key"`
			Self string `json:"self"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return Result{}, err
		}
		return Result{ExternalID: out.Key, URL: strings.TrimRight(base, "/") + "/browse/" + out.Key, State: "open"}, nil
	case "slack":
		if cfg.WebhookURL == "" {
			return Result{}, errors.New("slack integration needs webhook_url")
		}
		text := "*[" + strings.ToUpper(issue.Severity) + "] " + issue.Title + "*\n" + issue.Body
		if issue.URL != "" {
			text += "\n" + issue.URL
		}
		_, _, err := doJSON(ctx, client, http.MethodPost, cfg.WebhookURL, nil, map[string]any{"text": text})
		return Result{State: "sent"}, err
	case "generic":
		if cfg.WebhookURL == "" {
			return Result{}, errors.New("generic integration needs webhook_url")
		}
		raw, _, err := doJSON(ctx, client, http.MethodPost, cfg.WebhookURL, nil, map[string]any{
			"event": "finding", "finding_id": issue.FindingID, "title": issue.Title,
			"body": issue.Body, "severity": issue.Severity, "status": issue.Status, "url": issue.URL,
		})
		res := Result{State: "sent"}
		if err == nil {
			var out struct {
				ID  string `json:"id"`
				URL string `json:"url"`
			}
			if json.Unmarshal(raw, &out) == nil {
				res.ExternalID, res.URL = out.ID, out.URL
			}
		}
		return res, err
	}
	return Result{}, fmt.Errorf("unsupported integration kind %q", kind)
}

// Sync updates the external issue state from the local finding status.
func Sync(ctx context.Context, kind string, cfg Config, externalID, findingStatus, comment string, client *http.Client) error {
	switch strings.ToLower(kind) {
	case "github":
		if externalID == "" {
			return errors.New("missing external issue id")
		}
		base := strings.TrimRight(cfg.APIBase, "/")
		if base == "" {
			base = "https://api.github.com"
		}
		state := "open"
		switch findingStatus {
		case "fixed", "resolved", "false_positive", "ignored", "duplicate":
			state = "closed"
		}
		body := map[string]any{"state": state}
		if comment != "" {
			body["body"] = comment
		}
		_, _, err := doJSON(ctx, client, http.MethodPatch, base+"/repos/"+cfg.Repo+"/issues/"+externalID,
			map[string]string{"Authorization": "Bearer " + cfg.Token, "Accept": "application/vnd.github+json"}, body)
		return err
	case "jira":
		if externalID == "" {
			return errors.New("missing external issue id")
		}
		if comment == "" {
			return nil
		}
		auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(cfg.Email+":"+cfg.Token))
		base := strings.TrimRight(cfg.BaseURL, "/")
		_, _, err := doJSON(ctx, client, http.MethodPost, base+"/rest/api/2/issue/"+externalID+"/comment",
			map[string]string{"Authorization": auth, "Accept": "application/json"}, map[string]any{"body": comment})
		return err
	case "slack", "generic":
		if cfg.WebhookURL == "" {
			return nil
		}
		text := "Finding status update: " + findingStatus
		if comment != "" {
			text += " — " + comment
		}
		if strings.EqualFold(kind, "slack") {
			_, _, err := doJSON(ctx, client, http.MethodPost, cfg.WebhookURL, nil, map[string]any{"text": text})
			return err
		}
		_, _, err := doJSON(ctx, client, http.MethodPost, cfg.WebhookURL, nil, map[string]any{"event": "finding_status", "status": findingStatus, "comment": comment})
		return err
	}
	return fmt.Errorf("unsupported integration kind %q", kind)
}

func issueLabels(sev string) []string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return []string{"security", "severity:critical"}
	case "high":
		return []string{"security", "severity:high"}
	case "medium":
		return []string{"security", "severity:medium"}
	case "low":
		return []string{"security", "severity:low"}
	}
	return []string{"security"}
}
