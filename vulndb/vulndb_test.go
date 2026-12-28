package vulndb

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestEmbeddedCatalogIntegrityAndMatch(t *testing.T) {
	cat, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cat.Vulnerabilities) < 1800 {
		t.Fatalf("expected full KEV catalog, got %d", len(cat.Vulnerabilities))
	}
	hits, err := Match("Apache Log4j CVE-2021-44228 RCE")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, h := range hits {
		if h.CVE == "CVE-2021-44228" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected CVE-2021-44228 in %v", hits)
	}
	hits2, _ := Match("CVE-2021-44228")
	if len(hits2) == 0 || hits2[0].CVE != "CVE-2021-44228" {
		t.Fatal("direct CVE match failed")
	}
	none, _ := Match("totally unrelated banner xyz")
	if len(none) != 0 {
		t.Fatalf("expected no false positives, got %v", none)
	}
}

func TestSyncKEVETagOffline(t *testing.T) {
	var calls int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		_ = json.NewEncoder(w).Encode(Catalog{CatalogVersion: "1", Vulnerabilities: []Entry{{CVE: "CVE-2020-0001", Vendor: "Acme", Product: "Widget"}}})
	}))
	defer ts.Close()
	dir := t.TempDir()
	r1, err := SyncKEV(context.Background(), ts.URL, dir, ts.Client())
	if err != nil || !r1.Updated || r1.Count != 1 {
		t.Fatalf("r1=%+v err=%v", r1, err)
	}
	r2, err := SyncKEV(context.Background(), ts.URL, dir, ts.Client())
	if err != nil || r2.Updated {
		t.Fatalf("r2=%+v err=%v", r2, err)
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("expected 2 calls, got %d", calls)
	}
}
