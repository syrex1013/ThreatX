package evidence

import (
	"testing"

	"github.com/syrex1013/ThreatX/traffic"
)

func TestAutoLinkTargetParsingAndScoring(t *testing.T) {
	text := `PoC (workdir /app/data/tasks/5/i1): curl https://api.pay.changelly.com/api/checkout/v1/payments/dbf17d7c?x=1
also GET /api/checkout/v1/payments/other and /workspace/out.json`
	targets := extractAutoTargets(text)
	if len(targets) != 1 || targets[0].host != "api.pay.changelly.com" || targets[0].path != "/api/checkout/v1/payments/dbf17d7c" || targets[0].query != "x=1" {
		t.Fatalf("targets = %+v", targets)
	}
	paths := extractAutoPaths(text)
	for _, p := range paths {
		if p == "/app/data/tasks/5/i1" || p == "/workspace/out.json" || p == "//api.pay.changelly.com/api/checkout/v1/payments/dbf17d7c" {
			t.Fatalf("unexpected path hint %q in %v", p, paths)
		}
	}

	hostOK := func(h string) bool { return h == "api.pay.changelly.com" }
	exact := traffic.ExchangeMeta{URL: "https://api.pay.changelly.com/api/checkout/v1/payments/dbf17d7c?x=1"}
	if got := scoreAutoExchange(exact, targets, paths, hostOK); got != 110 {
		t.Fatalf("exact score = %d", got)
	}
	noQuery := traffic.ExchangeMeta{URL: "https://api.pay.changelly.com/api/checkout/v1/payments/dbf17d7c?x=2"}
	if got := scoreAutoExchange(noQuery, targets, paths, hostOK); got != 80 {
		t.Fatalf("path score = %d", got)
	}
	pathOnly := traffic.ExchangeMeta{URL: "https://api.pay.changelly.com/api/checkout/v1/payments/other"}
	if got := scoreAutoExchange(pathOnly, targets[:0], paths, hostOK); got != 75 {
		t.Fatalf("path hint score = %d", got)
	}
	child := traffic.ExchangeMeta{URL: "https://api.pay.changelly.com/api/checkout/v1/payments/other/extra"}
	if got := scoreAutoExchange(child, nil, paths, hostOK); got != 65 {
		t.Fatalf("child path score = %d", got)
	}
	wrongHost := traffic.ExchangeMeta{URL: "https://other.example/api/checkout/v1/payments/other"}
	if got := scoreAutoExchange(wrongHost, targets, paths, hostOK); got != 0 {
		t.Fatalf("wrong-host score = %d", got)
	}
}
