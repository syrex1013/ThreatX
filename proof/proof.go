// Package proof is the executable verification contract shared by finding
// verification, exploit chains, retests and goal proof. A finding is only
// verified when its evidence quote appears in proof traffic and is absent from
// the benign baseline control (a controlled difference), plus any class oracle
// (CORS headers, redirect Location).
package proof

import (
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
	"unicode/utf8"
)

const (
	// MinPOE is the minimum proof-of-exploit level accepted for verification.
	MinPOE = 3
	// MinQuoteRunes ignores shorter normalized quotes: "x7" proves nothing.
	MinQuoteRunes = 8
	// NoteQuoteLen caps quotes echoed into verification notes.
	NoteQuoteLen = 60
)

// Code classifies a verification decision for callers that map it to statuses.
type Code string

const (
	CodeVerified     Code = ""
	CodeNoProof      Code = "no_proof"
	CodePOE          Code = "poe"
	CodeNoQuotes     Code = "no_quotes"
	CodeQuoteShort   Code = "quote_short"
	CodeQuoteMissing Code = "quote_missing"
	CodeNoBaseline   Code = "no_baseline"
	CodeControlMatch Code = "control_match"
	CodeClassOracle  Code = "class_oracle"
)

// Snapshot is one captured HTTP exchange bound as evidence.
type Snapshot struct {
	ReqHead  string
	RespHead string
	Body     string
}

// FindingInput carries the bound traffic and the agent's evidence claim.
type FindingInput struct {
	VulnClass string
	POE       int
	Quotes    []string
	Proofs    []Snapshot
	Baselines []Snapshot
	// MinPOE and MinQuoteRunes default to the package constants when zero.
	MinPOE        int
	MinQuoteRunes int
}

// Decision is the outcome of VerifyFinding.
type Decision struct {
	Verified bool
	Code     Code
	Reason   string
}

// NormalizeText trims and collapses every whitespace run to one space, keeping case.
func NormalizeText(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// ShortQuote clips a quote to NoteQuoteLen runes for notes.
func ShortQuote(q string) string {
	r := []rune(q)
	if len(r) <= NoteQuoteLen {
		return q
	}
	return string(r[:NoteQuoteLen])
}

func proofBody(class, body string) string {
	if isXSSClass(class) {
		body = html.UnescapeString(body)
	}
	return NormalizeText(body)
}

func isXSSClass(vulnClass string) bool {
	for _, token := range classTokens(vulnClass) {
		if token == "xss" || token == "reflectedxss" || token == "storedxss" || token == "domxss" {
			return true
		}
	}
	return false
}

func isRedirectClass(vulnClass string) bool {
	for _, token := range classTokens(vulnClass) {
		if token == "redirect" || token == "openredirect" {
			return true
		}
	}
	return false
}

func classTokens(vulnClass string) []string {
	return strings.FieldsFunc(strings.ToLower(strings.TrimSpace(vulnClass)), func(r rune) bool {
		return r < 'a' || r > 'z'
	})
}

// VerifyFinding applies the shared verification predicate: bound proof traffic,
// POE at or above the minimum, quotable evidence present in the proof body and
// absent from the benign baseline control, plus class-specific oracles.
func VerifyFinding(in FindingInput) Decision {
	if len(in.Proofs) == 0 {
		return Decision{Code: CodeNoProof, Reason: "no proof traffic bound"}
	}
	if IsCORSFinding(in.VulnClass) {
		for _, p := range in.Proofs {
			if err := ValidateCORSProofHeads(p.ReqHead, p.RespHead); err != nil {
				return Decision{Code: CodeClassOracle, Reason: "CORS proof validation failed: " + err.Error()}
			}
		}
	}
	minPOE := in.MinPOE
	if minPOE <= 0 {
		minPOE = MinPOE
	}
	if in.POE < minPOE {
		return Decision{Code: CodePOE, Reason: fmt.Sprintf("POE L%d below L3", in.POE)}
	}
	if len(in.Quotes) == 0 {
		return Decision{Code: CodeNoQuotes, Reason: "no evidence quotes provided"}
	}
	minRunes := in.MinQuoteRunes
	if minRunes <= 0 {
		minRunes = MinQuoteRunes
	}
	var checked []string
	for _, q := range in.Quotes {
		if utf8.RuneCountInString(NormalizeText(q)) >= minRunes {
			checked = append(checked, q)
		}
	}
	if len(checked) == 0 {
		return Decision{Code: CodeQuoteShort, Reason: "evidence quote too short"}
	}
	proofs := make([]string, len(in.Proofs))
	for i, p := range in.Proofs {
		proofs[i] = proofBody(in.VulnClass, p.Body)
	}
	for _, q := range checked {
		nq := proofBody(in.VulnClass, q)
		if nq == "" || !quoteInBodies(nq, proofs) {
			if nq == "" {
				return Decision{Code: CodeQuoteShort, Reason: "evidence quote too short"}
			}
			return Decision{Code: CodeQuoteMissing, Reason: "quote not found in bound evidence: " + ShortQuote(q)}
		}
	}
	if len(in.Baselines) == 0 {
		return Decision{Code: CodeNoBaseline, Reason: "no baseline traffic bound"}
	}
	baselines := make([]string, len(in.Baselines))
	for i, b := range in.Baselines {
		baselines[i] = proofBody(in.VulnClass, b.Body)
	}
	for _, q := range checked {
		nq := proofBody(in.VulnClass, q)
		if quoteInBodies(nq, baselines) {
			return Decision{Code: CodeControlMatch, Reason: "quote also present in baseline control (not a controlled difference): " + ShortQuote(q)}
		}
	}
	if err := classOracle(in.VulnClass, in.Proofs, in.Baselines, checked[0]); err != nil {
		return Decision{Code: CodeClassOracle, Reason: err.Error()}
	}
	return Decision{Verified: true}
}

func quoteInBodies(nq string, bodies []string) bool {
	for _, b := range bodies {
		if strings.Contains(b, nq) {
			return true
		}
	}
	return false
}

// classOracle applies class-specific controlled-difference checks beyond the
// baseline-absence rule. A nil return means the class oracle accepts the proof.
func classOracle(vulnClass string, proofs, baselines []Snapshot, quote string) error {
	if isRedirectClass(vulnClass) && len(proofs) > 0 {
		loc := responseLocation(proofs[0].RespHead)
		if loc == "" {
			return errors.New("redirect oracle: proof response carries no Location header")
		}
		if len(baselines) > 0 {
			baseLoc := responseLocation(baselines[0].RespHead)
			if baseLoc != "" && baseLoc == loc {
				return errors.New("redirect oracle: proof Location matches baseline Location")
			}
		}
		if strings.TrimSpace(quote) != "" && !strings.Contains(loc, strings.TrimSpace(quote)) && !strings.Contains(proofBody(vulnClass, proofs[0].Body), NormalizeText(quote)) {
			return errors.New("redirect oracle: quote is not in the redirect Location or proof body")
		}
	}
	return nil
}

// responseLocation extracts the Location header from a raw response head block.
func responseLocation(respHead string) string {
	lines := strings.Split(strings.ReplaceAll(strings.ReplaceAll(respHead, "\r\n", "\n"), "\r", "\n"), "\n")
	if len(lines) < 1 {
		return ""
	}
	h := http.Header{}
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		h.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}
	return strings.TrimSpace(h.Get("Location"))
}

// ErrControlMatch is returned when a probe's benign control matched the same
// oracle as the attack payload: the signal is an app-level response, not the vuln.
var ErrControlMatch = errors.New("fp-guard: control request matched the same oracle; signal is not class-specific")

// Differential is the chain-probe predicate: a positive primary match is only a
// controlled difference when the benign control does not match the same oracle.
func Differential(positive, controlMatched bool) error {
	if !positive {
		return errors.New("probe did not match its oracle")
	}
	if controlMatched {
		return ErrControlMatch
	}
	return nil
}

// BodiesDifferential is the quote-free differential check used where only
// bound exchanges are available (for example gating a retest upgrade): at
// least one proof body must differ from every benign baseline body.
func BodiesDifferential(proofs, baselines []Snapshot) error {
	if len(proofs) == 0 {
		return errors.New("no proof traffic bound")
	}
	if len(baselines) == 0 {
		return errors.New("no baseline traffic bound")
	}
	base := make([]string, len(baselines))
	for i, b := range baselines {
		base[i] = NormalizeText(b.Body)
	}
	for _, p := range proofs {
		np := NormalizeText(p.Body)
		differs := false
		for _, nb := range base {
			if np != nb {
				differs = true
				break
			}
		}
		if differs {
			return nil
		}
	}
	return errors.New("proof response matches the benign baseline control (no controlled difference)")
}
