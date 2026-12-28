package agent

import (
	"strings"
	"testing"
)

func TestClassifyCoverageText(t *testing.T) {
	ms := ClassifyCoverageText("Reflected XSS via <script> and SQL injection on /login")
	got := map[string]bool{}
	for _, m := range ms {
		got[m.Domain] = true
	}
	if !got["xss"] || !got["sqli"] {
		t.Fatalf("classified = %+v", ms)
	}
	if got["ssrf"] || got["rce"] {
		t.Fatalf("false positive domains: %+v", ms)
	}
}

func TestClassifyCoverageTextNoMatch(t *testing.T) {
	if ms := ClassifyCoverageText("the server responded with a 200 and a login page"); len(ms) != 0 {
		t.Fatalf("plain text matched domains: %+v", ms)
	}
}

func TestExtractCoverageDomainsMulti(t *testing.T) {
	ds := ExtractCoverageDomains("Auth bypass and SSRF to metadata 169.254.169.254 plus path traversal ../etc/passwd")
	joined := strings.Join(ds, ",")
	for _, want := range []string{"ssrf", "lfi"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %s in %v", want, ds)
		}
	}
}
