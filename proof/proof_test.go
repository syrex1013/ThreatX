package proof

import (
	"errors"
	"strings"
	"testing"
)

func baseInput() FindingInput {
	return FindingInput{
		VulnClass: "sqli",
		POE:       3,
		Quotes:    []string{"user admin: x7"},
		Proofs:    []Snapshot{{ReqHead: "GET /?id=1' HTTP/1.1\nHost: t\n", RespHead: "HTTP/1.1 200 OK\n", Body: "HTTP/1.1 200 OK\nuser   admin:\tx7\nend of dump"}},
		Baselines: []Snapshot{{RespHead: "HTTP/1.1 200 OK\n", Body: "HTTP/1.1 200 OK\nlogin form"}},
	}
}

func TestVerifyFindingControlledDifference(t *testing.T) {
	dec := VerifyFinding(baseInput())
	if !dec.Verified {
		t.Fatalf("want verified, got %+v", dec)
	}
}

func TestVerifyFindingRejectsControlMatch(t *testing.T) {
	in := baseInput()
	in.Baselines = []Snapshot{{RespHead: "HTTP/1.1 200 OK\n", Body: "HTTP/1.1 200 OK\nuser admin: x7"}}
	dec := VerifyFinding(in)
	if dec.Verified || dec.Code != CodeControlMatch {
		t.Fatalf("quote present in baseline must not verify: %+v", dec)
	}
}

func TestVerifyFindingRequiresBaseline(t *testing.T) {
	in := baseInput()
	in.Baselines = nil
	dec := VerifyFinding(in)
	if dec.Verified || dec.Code != CodeNoBaseline || dec.Reason != "no baseline traffic bound" {
		t.Fatalf("want no_baseline, got %+v", dec)
	}
}

func TestVerifyFindingRejectsShortQuoteAndPOE(t *testing.T) {
	in := baseInput()
	in.Quotes = []string{"x7"}
	if dec := VerifyFinding(in); dec.Verified || dec.Code != CodeQuoteShort {
		t.Fatalf("short quote: %+v", dec)
	}
	in = baseInput()
	in.POE = 2
	if dec := VerifyFinding(in); dec.Verified || dec.Code != CodePOE {
		t.Fatalf("low poe: %+v", dec)
	}
}

func TestVerifyFindingCORSHeaders(t *testing.T) {
	in := baseInput()
	in.VulnClass = "cors"
	in.Proofs[0].ReqHead = "GET /api HTTP/1.1\nHost: t\nOrigin: https://evil.test\n"
	in.Proofs[0].RespHead = "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://evil.test\nAccess-Control-Allow-Credentials: true\n"
	if dec := VerifyFinding(in); !dec.Verified {
		t.Fatalf("valid CORS proof: %+v", dec)
	}
	in.Proofs[0].RespHead = "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true\n"
	if dec := VerifyFinding(in); dec.Verified || dec.Code != CodeClassOracle || !strings.Contains(dec.Reason, "CORS proof validation failed") {
		t.Fatalf("wildcard-with-credentials CORS must fail: %+v", dec)
	}
}

func TestVerifyFindingXSSDecodesEntities(t *testing.T) {
	in := baseInput()
	in.VulnClass = "reflected_xss"
	in.Quotes = []string{"<script>alert(1)</script>"}
	in.Proofs[0].Body = "HTTP/1.1 200 OK\n&lt;script&gt;alert(1)&lt;/script&gt;"
	in.Baselines[0].Body = "HTTP/1.1 200 OK\nsearch"
	if dec := VerifyFinding(in); !dec.Verified {
		t.Fatalf("entity-encoded reflection should verify for xss: %+v", dec)
	}
}

func TestVerifyFindingRedirectOracle(t *testing.T) {
	in := baseInput()
	in.VulnClass = "open_redirect"
	in.Quotes = []string{"https://evil.test"}
	in.Proofs[0].RespHead = "HTTP/1.1 302 Found\nLocation: https://evil.test/\n"
	in.Proofs[0].Body = "HTTP/1.1 302 Found\nredirecting to https://evil.test/"
	in.Baselines[0].RespHead = "HTTP/1.1 200 OK\n"
	if dec := VerifyFinding(in); !dec.Verified {
		t.Fatalf("redirect proof with Location: %+v", dec)
	}
	in.Proofs[0].RespHead = "HTTP/1.1 200 OK\n"
	if dec := VerifyFinding(in); dec.Verified || dec.Code != CodeClassOracle {
		t.Fatalf("redirect without Location must fail: %+v", dec)
	}
}

func TestDifferential(t *testing.T) {
	if err := Differential(true, false); err != nil {
		t.Fatalf("positive without control match: %v", err)
	}
	if err := Differential(true, true); !errors.Is(err, ErrControlMatch) {
		t.Fatalf("control match: %v", err)
	}
	if err := Differential(false, false); err == nil {
		t.Fatal("negative probe must fail")
	}
}

func TestBodiesDifferential(t *testing.T) {
	p := []Snapshot{{Body: "user admin: x7"}}
	if err := BodiesDifferential(p, []Snapshot{{Body: "user admin: x7"}}); err == nil {
		t.Fatal("identical proof and baseline bodies must not pass")
	}
	if err := BodiesDifferential(p, []Snapshot{{Body: "login form"}}); err != nil {
		t.Fatalf("differing bodies should pass: %v", err)
	}
	if err := BodiesDifferential(p, nil); err == nil {
		t.Fatal("missing baseline must fail")
	}
}

func TestDeepOracles(t *testing.T) {
	// Blind SSRF requires OOB confirmation.
	in := baseInput()
	in.VulnClass = "blind_ssrf"
	in.Oracle.OOBToken = "canary-abc123"
	if dec := VerifyFinding(in); dec.Verified || dec.Code != CodeClassOracle {
		t.Fatalf("blind class without hit must fail: %+v", dec)
	}
	in.Oracle.OOBHits = []string{"GET /cb?token=canary-abc123"}
	if dec := VerifyFinding(in); !dec.Verified {
		t.Fatalf("blind class with OOB hit should verify: %+v", dec)
	}
	// Time-blind SQLi requires a controlled timing delta.
	in = baseInput()
	in.Quotes = nil // no body quote needed for timing oracle
	in.Oracle.TimeDelayMS = 5200
	in.Oracle.BaselineDelayMS = 300
	if dec := VerifyFinding(in); !dec.Verified {
		t.Fatalf("time-blind sqli should verify: %+v", dec)
	}
	in.Oracle.TimeDelayMS = 800
	if dec := VerifyFinding(in); dec.Verified {
		t.Fatalf("insufficient time delta must not verify: %+v", dec)
	}
	// RCE marker echo.
	in = baseInput()
	in.VulnClass = "rce"
	in.Quotes = nil
	in.Oracle.Marker = "pwn-9f31c"
	in.Proofs[0].Body = "HTTP/1.1 200 OK\nuid=0; pwn-9f31c"
	if dec := VerifyFinding(in); !dec.Verified {
		t.Fatalf("rce marker should verify: %+v", dec)
	}
	in.Oracle.Marker = "missing-marker"
	if dec := VerifyFinding(in); dec.Verified {
		t.Fatalf("missing marker must fail: %+v", dec)
	}
	// IDOR requires owner-equivalent response.
	in = baseInput()
	in.VulnClass = "idor"
	in.Oracle.SecondPrincipal = []Snapshot{{Body: "different"}}
	if dec := VerifyFinding(in); dec.Verified || dec.Code != CodeClassOracle {
		t.Fatalf("IDOR without owner match must fail: %+v", dec)
	}
	in.Oracle.SecondPrincipal = []Snapshot{{Body: "HTTP/1.1 200 OK\nuser admin: x7\nend of dump"}}
	if dec := VerifyFinding(in); !dec.Verified {
		t.Fatalf("IDOR with owner match should verify: %+v", dec)
	}
}
