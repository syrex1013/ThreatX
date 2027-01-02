package db

import (
	"context"
	"math"
	"strings"
)

var techniqueKeywords = []struct {
	name     string
	keywords []string
}{
	{"sqli", []string{"sqli", "sql injection", "sql_injection", "sql-injection"}},
	{"xss", []string{"xss", "cross-site scripting", "cross site scripting"}},
	{"ssrf", []string{"ssrf", "server-side request"}},
	{"idor", []string{"idor", "bola", "insecure direct object", "broken object"}},
	{"auth", []string{"auth bypass", "authentication bypass", "login bypass", "missing auth", "session fixation", "auth_check"}},
	{"access_control", []string{"access control", "privilege escalation", "priv esc", "authorization bypass"}},
	{"graphql", []string{"graphql"}},
	{"jwt", []string{"jwt", "oauth", "oidc", "saml"}},
	{"race", []string{"race condition", "race ", "business logic"}},
	{"rce", []string{"rce", "remote code execution", "command injection", "cmdi"}},
	{"traversal", []string{"path traversal", "directory traversal", "lfi"}},
	{"upload", []string{"file upload", "unrestricted upload"}},
	{"xxe", []string{"xxe", "xml external"}},
	{"ssti", []string{"ssti", "template injection"}},
	{"redirect", []string{"open redirect", "open_redirect"}},
	{"cors", []string{"cors", "cross-origin"}},
	{"secret", []string{"secret", "info leak", "information disclosure", "exposure", "api key"}},
}

// TechniqueFromText deterministically classifies free text into a technique
// category used for precision telemetry and lesson lifecycle.
func TechniqueFromText(text string) string {
	low := strings.ToLower(text)
	for _, t := range techniqueKeywords {
		for _, kw := range t.keywords {
			if strings.Contains(low, kw) {
				return t.name
			}
		}
	}
	// Fall back to action categories / generic tokens.
	switch {
	case strings.Contains(low, "subdomain") || strings.Contains(low, "directory") || strings.Contains(low, "fingerprint") || strings.Contains(low, "recon"):
		return "discovery"
	case strings.Contains(low, "config") || strings.Contains(low, "misconfig"):
		return "config"
	case strings.Contains(low, "input") || strings.Contains(low, "validation"):
		return "input_validation"
	}
	return "general"
}

func techniquePatterns(tech string) []string {
	tech = strings.ToLower(strings.TrimSpace(tech))
	for _, t := range techniqueKeywords {
		if t.name != tech {
			continue
		}
		out := make([]string, 0, len(t.keywords))
		for _, kw := range t.keywords {
			out = append(out, "%"+strings.ToLower(kw)+"%")
		}
		return out
	}
	if tech == "" || tech == "general" {
		return nil
	}
	return []string{"%" + tech + "%"}
}

// TechniquePrecision returns verified_true, total_reported and a bounded
// precision multiplier (0.7x..1.3x) derived from findings and failed angles.
func (d *DB) TechniquePrecision(ctx context.Context, technique string) (verified, total int, multiplier float64) {
	multiplier = 1.0
	if d == nil {
		return 0, 0, 1.0
	}
	patterns := techniquePatterns(technique)
	if len(patterns) == 0 {
		return 0, 0, 1.0
	}
	var v, t int
	err := d.QueryRowContext(ctx, `
SELECT
  COUNT(*) FILTER (WHERE LOWER(COALESCE(verification_status,''))='verified' OR LOWER(COALESCE(status,'')) IN ('confirmed','resolved','fixed')) AS verified,
  COUNT(*) AS total
FROM findings
WHERE LOWER(COALESCE(vulnclass,'') || ' ' || COALESCE(name,'') || ' ' || COALESCE(summary,'')) LIKE ANY($1::text[])`, patterns).Scan(&v, &t)
	if err != nil {
		return 0, 0, 1.0
	}
	// Failed angles count as non-verified attempts for the same technique.
	var failed int
	_ = d.QueryRowContext(ctx, `
SELECT COUNT(*) FROM failed_angles
WHERE LOWER(COALESCE(angle,'') || ' ' || COALESCE(reason,'')) LIKE ANY($1::text[])`, patterns).Scan(&failed)
	total = t + failed
	verified = v
	if verified > total {
		verified = total
	}
	if total == 0 {
		// No observations: neutral multiplier.
		return 0, 0, 1.0
	}
	// Laplace smoothing keeps small samples near 1.0x.
	precision := float64(verified+1) / float64(total+2)
	multiplier = 0.7 + 0.6*precision
	if multiplier < 0.7 {
		multiplier = 0.7
	}
	if multiplier > 1.3 {
		multiplier = 1.3
	}
	multiplier = math.Round(multiplier*1000) / 1000
	return verified, total, multiplier
}

// TechniquePrecisionMultiplier is the bounded multiplier for an intent summary.
func (d *DB) TechniquePrecisionMultiplier(ctx context.Context, text string) float64 {
	tech := TechniqueFromText(text)
	if tech == "general" {
		return 1.0
	}
	_, _, m := d.TechniquePrecision(ctx, tech)
	return m
}

// RefreshTechniquePrecision updates the persisted telemetry row for one
// technique from current findings/failed angles (idempotent).
func (d *DB) RefreshTechniquePrecision(ctx context.Context, technique string) error {
	if d == nil {
		return nil
	}
	tech := strings.ToLower(strings.TrimSpace(technique))
	if tech == "" || tech == "general" {
		return nil
	}
	v, t, _ := d.TechniquePrecision(ctx, tech)
	_, err := d.ExecContext(ctx, `
INSERT INTO technique_precision(technique,total_reported,verified_true,updated_at)
VALUES($1,$2,$3,now())
ON CONFLICT (technique) DO UPDATE SET total_reported=EXCLUDED.total_reported, verified_true=EXCLUDED.verified_true, updated_at=now()`, tech, t, v)
	return err
}

// RecordTechniqueObservation adds one observation to the precision table.
func (d *DB) RecordTechniqueObservation(ctx context.Context, technique string, verified bool) error {
	if d == nil {
		return nil
	}
	tech := strings.ToLower(strings.TrimSpace(technique))
	if tech == "" {
		return nil
	}
	inc := 0
	if verified {
		inc = 1
	}
	_, err := d.ExecContext(ctx, `
INSERT INTO technique_precision(technique,total_reported,verified_true,updated_at)
VALUES($1,1,$2,now())
ON CONFLICT (technique) DO UPDATE SET
  total_reported=technique_precision.total_reported+1,
  verified_true=technique_precision.verified_true+EXCLUDED.verified_true,
  updated_at=now()`, tech, inc)
	return err
}
