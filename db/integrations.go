package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// IssueIntegration is one configured external tracker/chat webhook.
type IssueIntegration struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	Kind      string          `json:"kind"`
	Config    json.RawMessage `json:"config"`
	Enabled   bool            `json:"enabled"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// FindingExternalLink links a finding to an external issue/message.
type FindingExternalLink struct {
	ID            int64     `json:"id"`
	FindingID     int64     `json:"finding_id"`
	IntegrationID int64     `json:"integration_id"`
	ExternalID    string    `json:"external_id"`
	URL           string    `json:"url"`
	State         string    `json:"state"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func validIntegrationKind(k string) bool {
	switch k {
	case "github", "jira", "slack", "generic":
		return true
	}
	return false
}

func (d *DB) SaveIssueIntegration(name, kind string, config json.RawMessage, enabled bool) (*IssueIntegration, error) {
	if !validIntegrationKind(kind) {
		return nil, errors.New("kind must be github, jira, slack or generic")
	}
	if len(config) == 0 {
		config = json.RawMessage(`{}`)
	}
	var i IssueIntegration
	err := d.QueryRow(`INSERT INTO issue_integrations(name, kind, config, enabled) VALUES($1,$2,$3,$4)
		ON CONFLICT (name) DO UPDATE SET kind=EXCLUDED.kind, config=EXCLUDED.config, enabled=EXCLUDED.enabled, updated_at=now()
		RETURNING id, name, kind, config, enabled, created_at, updated_at`, name, kind, config, enabled).
		Scan(&i.ID, &i.Name, &i.Kind, &i.Config, &i.Enabled, &i.CreatedAt, &i.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &i, nil
}

func (d *DB) ListIssueIntegrations() ([]IssueIntegration, error) {
	rows, err := d.Query(`SELECT id, name, kind, config, enabled, created_at, updated_at FROM issue_integrations ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IssueIntegration{}
	for rows.Next() {
		var i IssueIntegration
		if err := rows.Scan(&i.ID, &i.Name, &i.Kind, &i.Config, &i.Enabled, &i.CreatedAt, &i.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (d *DB) GetIssueIntegration(id int64) (*IssueIntegration, error) {
	var i IssueIntegration
	err := d.QueryRow(`SELECT id, name, kind, config, enabled, created_at, updated_at FROM issue_integrations WHERE id=$1`, id).
		Scan(&i.ID, &i.Name, &i.Kind, &i.Config, &i.Enabled, &i.CreatedAt, &i.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &i, nil
}

func (d *DB) DeleteIssueIntegration(id int64) error {
	res, err := d.Exec(`DELETE FROM issue_integrations WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (d *DB) SaveFindingExternalLink(findingID, integrationID int64, externalID, url, state string) (*FindingExternalLink, error) {
	var l FindingExternalLink
	err := d.QueryRow(`INSERT INTO finding_external_links(finding_id, integration_id, external_id, url, state)
		VALUES($1,$2,$3,$4,$5)
		ON CONFLICT (finding_id, integration_id, external_id) DO UPDATE SET url=EXCLUDED.url, state=EXCLUDED.state, updated_at=now()
		RETURNING id, finding_id, integration_id, external_id, url, state, created_at, updated_at`,
		findingID, integrationID, externalID, url, state).
		Scan(&l.ID, &l.FindingID, &l.IntegrationID, &l.ExternalID, &l.URL, &l.State, &l.CreatedAt, &l.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &l, nil
}

func (d *DB) ListFindingExternalLinks(findingID int64) ([]FindingExternalLink, error) {
	rows, err := d.Query(`SELECT id, finding_id, integration_id, external_id, url, state, created_at, updated_at
		FROM finding_external_links WHERE finding_id=$1 ORDER BY id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingExternalLink{}
	for rows.Next() {
		var l FindingExternalLink
		if err := rows.Scan(&l.ID, &l.FindingID, &l.IntegrationID, &l.ExternalID, &l.URL, &l.State, &l.CreatedAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}
