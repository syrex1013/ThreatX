// Package knowledge embeds a small, attributed security taxonomy pack used by
// the planner and worker tools. The pack is generated from the official sources
// by scripts/knowledge/build.py; it is not a training corpus and contains no
// scraped lab material.
package knowledge

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

//go:embed data/attack.json data/wstg.json data/cwe.json data/techniques.json data/payloads.json
var dataFS embed.FS

// Entry is one taxonomy record. Descriptions are capped by the build script;
// Truncated marks that the full text is at URL.
type Entry struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    []string `json:"category,omitempty"`
	Status      string   `json:"status,omitempty"`
	Description string   `json:"description,omitempty"`
	Truncated   bool     `json:"truncated,omitempty"`
	URL         string   `json:"url,omitempty"`
	// Technique overlay (data/techniques.json): capability verbs are base
	// verbs from the agent capability vocabulary.
	Requires  []string `json:"requires,omitempty"`
	Produces  []string `json:"produces,omitempty"`
	ChainNext []string `json:"chain_next,omitempty"`
	Vectors   []string `json:"vectors,omitempty"`
	FpGuards  []string `json:"fp_guards,omitempty"`
}

// SourceInfo describes one embedded source. The data files keep their own
// licenses; see knowledge/NOTICE and knowledge/licenses.
type SourceInfo struct {
	Source      string `json:"source"`
	Title       string `json:"title"`
	License     string `json:"license"`
	LicenseURL  string `json:"license_url"`
	SourceURL   string `json:"source_url"`
	RetrievedAt string `json:"retrieved_at"`
	Entries     int    `json:"entries"`
}

type source struct {
	info    SourceInfo
	entries []Entry
	byID    map[string]int
}

// Pack is the loaded knowledge pack.
type Pack struct {
	sources map[string]*source
	names   []string
}

var (
	defaultOnce sync.Once
	defaultPack *Pack
	defaultErr  error
)

// Default returns the embedded pack, loading it once. A malformed embedded pack
// is a build error, not a runtime condition; the error is returned so a caller
// can fail at startup.
func Default() (*Pack, error) {
	defaultOnce.Do(func() { defaultPack, defaultErr = Load() })
	return defaultPack, defaultErr
}

// Load parses the embedded sources. It is exported for tests and for callers
// that want to fail before the first lookup.
func Load() (*Pack, error) {
	p := &Pack{sources: map[string]*source{}}
	for _, name := range []string{"attack", "wstg", "cwe"} {
		raw, err := dataFS.ReadFile("data/" + name + ".json")
		if err != nil {
			return nil, fmt.Errorf("knowledge: read %s: %w", name, err)
		}
		var file struct {
			Source      string  `json:"source"`
			Title       string  `json:"title"`
			License     string  `json:"license"`
			LicenseURL  string  `json:"license_url"`
			SourceURL   string  `json:"source_url"`
			RetrievedAt string  `json:"retrieved_at"`
			Entries     []Entry `json:"entries"`
		}
		if err := json.Unmarshal(raw, &file); err != nil {
			return nil, fmt.Errorf("knowledge: parse %s: %w", name, err)
		}
		if file.Source != name {
			return nil, fmt.Errorf("knowledge: %s.json declares source %q", name, file.Source)
		}
		if len(file.Entries) == 0 {
			return nil, fmt.Errorf("knowledge: %s has no entries", name)
		}
		s := &source{
			info: SourceInfo{
				Source:      file.Source,
				Title:       file.Title,
				License:     file.License,
				LicenseURL:  file.LicenseURL,
				SourceURL:   file.SourceURL,
				RetrievedAt: file.RetrievedAt,
				Entries:     len(file.Entries),
			},
			entries: file.Entries,
			byID:    make(map[string]int, len(file.Entries)),
		}
		for i, e := range file.Entries {
			id := strings.ToUpper(strings.TrimSpace(e.ID))
			if id == "" || strings.TrimSpace(e.Name) == "" {
				return nil, fmt.Errorf("knowledge: %s has an entry without id or name", name)
			}
			if _, exists := s.byID[id]; exists {
				return nil, fmt.Errorf("knowledge: %s has duplicate id %s", name, id)
			}
			s.byID[id] = i
		}
		p.sources[name] = s
		p.names = append(p.names, name)
	}
	sort.Strings(p.names)
	if err := p.applyTechniques(); err != nil {
		return nil, err
	}
	return p, nil
}

// SourceNames returns the embedded source names in stable order.
// Entries returns a copy of all taxonomy entries in one source (e.g. wstg).
func (p *Pack) Entries(source string) []Entry {
	if p == nil {
		return nil
	}
	s, ok := p.sources[strings.ToLower(strings.TrimSpace(source))]
	if !ok {
		return nil
	}
	out := make([]Entry, len(s.entries))
	copy(out, s.entries)
	return out
}

func (p *Pack) SourceNames() []string {
	if p == nil {
		return nil
	}
	out := make([]string, len(p.names))
	copy(out, p.names)
	return out
}

// SourceInfo returns the metadata for one source.
func (p *Pack) SourceInfo(name string) (SourceInfo, bool) {
	if p == nil {
		return SourceInfo{}, false
	}
	s, ok := p.sources[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return SourceInfo{}, false
	}
	return s.info, true
}

// Lookup returns the entry with the exact id in one source.
func (p *Pack) Lookup(source, id string) (Entry, bool) {
	if p == nil {
		return Entry{}, false
	}
	s, ok := p.sources[strings.ToLower(strings.TrimSpace(source))]
	if !ok {
		return Entry{}, false
	}
	i, ok := s.byID[strings.ToUpper(strings.TrimSpace(id))]
	if !ok {
		return Entry{}, false
	}
	return s.entries[i], true
}

// Search returns up to limit matches for query in one source and the total
// number of matches before the limit. An exact id wins and returns one entry.
func (p *Pack) Search(source, query string, limit int) ([]Entry, int, error) {
	if p == nil {
		return nil, 0, fmt.Errorf("knowledge pack is not loaded")
	}
	s, ok := p.sources[strings.ToLower(strings.TrimSpace(source))]
	if !ok {
		return nil, 0, fmt.Errorf("unknown knowledge source %q (valid: %s)", source, strings.Join(p.names, ", "))
	}
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, 0, fmt.Errorf("query is required")
	}
	if i, ok := s.byID[strings.ToUpper(q)]; ok {
		return []Entry{s.entries[i]}, 1, nil
	}
	tokens := strings.Fields(strings.ToLower(q))
	if len(tokens) == 0 {
		return nil, 0, fmt.Errorf("query is required")
	}
	type hit struct {
		entry Entry
		score int
	}
	hits := make([]hit, 0, 16)
	lowerQuery := strings.ToLower(q)
	for _, e := range s.entries {
		hay := strings.ToLower(strings.Join([]string{
			e.ID, e.Name, strings.Join(e.Category, " "), e.Status, e.Description,
		}, " "))
		if !containsAll(hay, tokens) {
			continue
		}
		score := 1
		name := strings.ToLower(e.Name)
		id := strings.ToLower(e.ID)
		switch {
		case strings.HasPrefix(name, lowerQuery):
			score += 4
		case strings.Contains(name, lowerQuery):
			score += 3
		}
		if strings.HasPrefix(id, lowerQuery) {
			score += 2
		}
		hits = append(hits, hit{entry: e, score: score})
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].entry.ID < hits[j].entry.ID
	})
	total := len(hits)
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}
	if len(hits) > limit {
		hits = hits[:limit]
	}
	out := make([]Entry, len(hits))
	for i := range hits {
		out[i] = hits[i].entry
	}
	return out, total, nil
}

func containsAll(hay string, tokens []string) bool {
	for _, token := range tokens {
		if !strings.Contains(hay, token) {
			return false
		}
	}
	return true
}

// applyTechniques merges the hand-authored technique overlay onto taxonomy
// entries. Keys are "<source>:<id>"; a key with no matching entry is a data
// error (fails Load like a malformed pack), so typos cannot silently drop.
func (p *Pack) applyTechniques() error {
	raw, err := dataFS.ReadFile("data/techniques.json")
	if err != nil {
		return fmt.Errorf("knowledge: read techniques: %w", err)
	}
	var overlay map[string]struct {
		Requires  []string `json:"requires"`
		Produces  []string `json:"produces"`
		ChainNext []string `json:"chain_next"`
		Vectors   []string `json:"vectors"`
		FpGuards  []string `json:"fp_guards"`
	}
	if err := json.Unmarshal(raw, &overlay); err != nil {
		return fmt.Errorf("knowledge: parse techniques: %w", err)
	}
	for key, tech := range overlay {
		srcName, id, found := strings.Cut(key, ":")
		if !found {
			return fmt.Errorf("knowledge: technique key %q has no source prefix", key)
		}
		s, ok := p.sources[strings.ToLower(srcName)]
		if !ok {
			return fmt.Errorf("knowledge: technique key %q references unknown source", key)
		}
		idx, ok := s.byID[strings.ToUpper(strings.TrimSpace(id))]
		if !ok {
			return fmt.Errorf("knowledge: technique key %q has no matching entry", key)
		}
		e := &s.entries[idx]
		e.Requires, e.Produces, e.ChainNext = tech.Requires, tech.Produces, tech.ChainNext
		e.Vectors, e.FpGuards = tech.Vectors, tech.FpGuards
	}
	return nil
}

// RankTechniques scores every entry that carries a technique overlay (Vectors
// non-empty) against free-text query plus optional extra trigger tokens, and
// returns up to limit entries with a positive score. Any token may match (unlike
// Search, which requires all tokens): the goal is to surface candidate techniques
// for an intent that merely mentions a class. Name/id hits weigh most, then
// description hits, then vector/guard text.
func (p *Pack) RankTechniques(query string, extra []string, limit int) []Entry {
	if p == nil || limit <= 0 {
		return nil
	}
	tokens := techniqueTokens(query, extra)
	if len(tokens) == 0 {
		return nil
	}
	type scored struct {
		e     Entry
		score int
	}
	var ranked []scored
	for _, s := range p.sources {
		for _, e := range s.entries {
			if len(e.Vectors) == 0 && len(e.FpGuards) == 0 {
				continue
			}
			name := strings.ToLower(e.Name)
			id := strings.ToLower(e.ID)
			desc := strings.ToLower(e.Description)
			vec := strings.ToLower(strings.Join(e.Vectors, " ") + " " + strings.Join(e.FpGuards, " "))
			score := 0
			for tok := range tokens {
				if strings.Contains(name, tok) || strings.Contains(id, tok) {
					score += 4
				}
				if strings.Contains(desc, tok) {
					score += 2
				}
				if strings.Contains(vec, tok) {
					score++
				}
			}
			if score > 0 {
				ranked = append(ranked, scored{e: e, score: score})
			}
		}
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		return ranked[i].e.ID < ranked[j].e.ID
	})
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	out := make([]Entry, len(ranked))
	for i := range ranked {
		out[i] = ranked[i].e
	}
	return out
}

// techniqueSynonymGroups expands common vulnerability shorthand into the words
// the knowledge pack uses, so "sqli" still matches "SQL Injection".
var techniqueSynonymGroups = map[string][]string{
	"sqli":   {"sql", "injection"},
	"nosqli": {"nosql", "injection"},
	"xss":    {"cross", "site", "scripting"},
	"ssrf":   {"server", "side", "request", "forgery"},
	"ssti":   {"template", "injection"},
	"rce":    {"code", "command", "execution"},
	"lfi":    {"file", "include", "traversal"},
	"csrf":   {"cross", "site", "request", "forgery"},
	"cors":   {"cross", "origin", "resource", "sharing"},
	"xxe":    {"xml", "external", "entity"},
	"idor":   {"insecure", "direct", "object", "reference", "authorization"},
	"bola":   {"object", "level", "authorization"},
	"bfla":   {"function", "level", "authorization"},
	"jwt":    {"json", "web", "token"},
	"oauth":  {"oauth", "authorization", "openid"},
	"saml":   {"saml", "assertion"},
	"race":   {"race", "condition", "timing"},
	"dos":    {"denial", "resource"},
	"redos":  {"regular", "expression", "denial"},
	"ato":    {"account", "takeover", "authentication"},
	"mfa":    {"multi", "factor", "authentication"},
	"2fa":    {"multi", "factor", "authentication"},

	"deserial":  {"deserialization"},
	"mass":      {"mass", "assignment"},
	"smuggl":    {"request", "smuggling"},
	"cache":     {"cache", "poisoning"},
	"host":      {"host", "header", "injection"},
	"open":      {"open", "redirect"},
	"prototype": {"prototype", "pollution"},
	"graphql":   {"graphql"},
	"grpc":      {"grpc"},
	"ldap":      {"ldap", "injection"},
	"webhook":   {"webhook"},
	"takeover":  {"subdomain", "takeover"},
	"csp":       {"content", "security", "policy"},
}

func techniqueTokens(query string, extra []string) map[string]bool {
	stop := map[string]bool{
		"the": true, "and": true, "for": true, "with": true, "this": true, "that": true,
		"from": true, "into": true, "test": true, "tests": true, "testing": true,
		"check": true, "checks": true, "verify": true, "find": true, "ensure": true,
		"target": true, "against": true, "using": true, "via": true, "run": true,
	}
	tokens := map[string]bool{}
	add := func(s string) {
		for _, tok := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-')
		}) {
			if len(tok) < 3 || stop[tok] {
				continue
			}
			tokens[tok] = true
			for _, syn := range techniqueSynonymGroups[tok] {
				tokens[syn] = true
			}
		}
	}
	add(query)
	for _, e := range extra {
		add(e)
	}
	return tokens
}

// NextVerbs returns the successor capability base verbs a held capability base
// verb enables, derived from the technique overlay's produces -> chain_next
// pairs (one source of truth; the old hardcoded Go map duplicated this and
// drifted). The result is deduplicated, deterministic, and excludes the input
// verb itself.
func (p *Pack) NextVerbs(base string) []string {
	if p == nil {
		return nil
	}
	base = strings.ToLower(strings.TrimSpace(base))
	if base == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	// Iterate sources/entries in a stable order so the output is deterministic.
	for _, name := range p.names {
		s, ok := p.sources[name]
		if !ok {
			continue
		}
		for i := range s.entries {
			e := &s.entries[i]
			has := false
			for _, pr := range e.Produces {
				if verbBase(pr) == base {
					has = true
					break
				}
			}
			if !has {
				continue
			}
			for _, cn := range e.ChainNext {
				v := verbBase(cn)
				if v == "" || v == base || seen[v] {
					continue
				}
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	sort.Strings(out)
	return out
}

func verbBase(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if i := strings.IndexByte(v, '_'); i > 0 {
		return v[:i]
	}
	return v
}

// PayloadMenu returns the curated payload variants for a probe kind (sqli, xss,
// ssrf, idor, auth, open_redirect, ssti, cmdi, lfi, xxe). Unknown kinds return
// nil so callers can keep their own fallback.
func (p *Pack) PayloadMenu(kind string) []string {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		return nil
	}
	raw, err := dataFS.ReadFile("data/payloads.json")
	if err != nil {
		return nil
	}
	var m map[string][]string
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return append([]string(nil), m[kind]...)
}

// PayloadKinds lists the kinds that have a curated payload menu.
func (p *Pack) PayloadKinds() []string {
	raw, err := dataFS.ReadFile("data/payloads.json")
	if err != nil {
		return nil
	}
	var m map[string][]string
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
