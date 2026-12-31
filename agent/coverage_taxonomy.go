package agent

import (
	"sort"
	"strings"

	"github.com/syrex1013/ThreatX/db"
)

// canonicalRiskAreas is the code-owned vulnclass taxonomy for comparable gaps.
var canonicalRiskAreas = []string{
	"sqli", "nosql", "xss", "ssti", "command_injection", "idor", "mass_assignment",
	"ssrf", "path_traversal", "file_upload", "business_logic", "race",
	"session", "jwt", "oauth", "cors", "security_headers",
	"graphql", "websocket", "grpc", "subdomain_takeover",
	"info_disclosure", "secrets", "dependency_cve", "auth_bypass", "access_control",
	"route_discovery",
}

func canonicalRiskAreaSet() map[string]bool {
	m := make(map[string]bool, len(canonicalRiskAreas))
	for _, c := range canonicalRiskAreas {
		m[c] = true
	}
	return m
}

// coverageMatrix builds per-surface tested risk classes from ledger entries.
func coverageMatrix(entries []db.CoverageEntry, surfaces []string) map[string][]string {
	tested := map[string]map[string]bool{}
	add := func(surface, risk string) {
		surface = strings.TrimSpace(surface)
		risk = strings.ToLower(strings.TrimSpace(risk))
		if surface == "" || risk == "" {
			return
		}
		if tested[surface] == nil {
			tested[surface] = map[string]bool{}
		}
		tested[surface][risk] = true
	}
	for _, e := range entries {
		add(e.Surface, e.RiskArea)
	}
	for _, s := range surfaces {
		s = strings.TrimSpace(s)
		if s != "" && tested[s] == nil {
			tested[s] = map[string]bool{}
		}
	}
	out := make(map[string][]string, len(tested))
	for surface, classes := range tested {
		list := make([]string, 0, len(classes))
		for c := range classes {
			list = append(list, c)
		}
		sort.Strings(list)
		out[surface] = list
	}
	return out
}

// surfaceRiskGaps returns (surface, class) pairs on known surfaces missing a class entry.
func surfaceRiskGaps(entries []db.CoverageEntry, surfaces []string, limit int) []db.CoverageGap {
	if limit <= 0 {
		return nil
	}
	canon := canonicalRiskAreaSet()
	tested := map[string]map[string]bool{}
	for _, e := range entries {
		s := strings.TrimSpace(e.Surface)
		r := strings.ToLower(strings.TrimSpace(e.RiskArea))
		if s == "" || r == "" {
			continue
		}
		if tested[s] == nil {
			tested[s] = map[string]bool{}
		}
		tested[s][r] = true
	}
	surfaceSet := map[string]bool{}
	for s := range tested {
		surfaceSet[s] = true
	}
	for _, s := range surfaces {
		if s = strings.TrimSpace(s); s != "" {
			surfaceSet[s] = true
		}
	}
	var out []db.CoverageGap
	for surface := range surfaceSet {
		for _, class := range canonicalRiskAreas {
			if class == "route_discovery" {
				continue
			}
			if !canon[class] {
				continue
			}
			if tested[surface] != nil && tested[surface][class] {
				continue
			}
			out = append(out, db.CoverageGap{Kind: db.GapUnrecordedRiskClass, Surface: surface, RiskArea: class})
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}
