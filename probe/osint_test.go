package probe

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func fakeClient(status int, body string, seen *map[string]string) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if seen != nil {
			(*seen)[r.URL.Host+r.URL.Path] = r.URL.String()
		}
		return &http.Response{
			StatusCode: status,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
			Request:    r,
		}, nil
	})}
}

func TestValidOSINTDomain(t *testing.T) {
	for _, ok := range []string{"example.com", "a.b.co.uk", "x1.y-2.z"} {
		if !ValidOSINTDomain(ok) {
			t.Fatalf("expected %q valid", ok)
		}
	}
	for _, bad := range []string{"", "http://evil.com", "evil.com/path", "evil.com:8080", "127.0.0.1", "-bad.com", "bad-.com", "a..b.com", strings.Repeat("a", 64) + ".com"} {
		if ValidOSINTDomain(bad) {
			t.Fatalf("expected %q invalid", bad)
		}
	}
}

func TestOSINTLookupRejectsBadInput(t *testing.T) {
	c := fakeClient(200, "[]", nil)
	if _, err := OSINTLookup(context.Background(), c, "subdomains", "https://evil.com/x", 10); err == nil {
		t.Fatal("expected error for URL-shaped query")
	}
	if _, err := OSINTLookup(context.Background(), c, "subdomains", "example.com", 10); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := OSINTLookup(context.Background(), c, "nonsense", "example.com", 10); err == nil {
		t.Fatal("expected error for unknown kind")
	}
}

func TestOSINTSubdomainsParsesCRTAndFilters(t *testing.T) {
	var seen map[string]string = map[string]string{}
	body := `[{"name_value":"*.api.example.com\nexample.com\n*.other.org"},{"name_value":"deep.sub.example.com"}]`
	res, err := OSINTLookup(context.Background(), fakeClient(200, body, &seen), "subdomains", "example.com", 100)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"api.example.com": true, "example.com": true, "deep.sub.example.com": true}
	if len(res.Items) != len(want) {
		t.Fatalf("items=%v", res.Items)
	}
	for _, it := range res.Items {
		if !want[it] {
			t.Fatalf("unexpected item %q (other.org must be filtered)", it)
		}
	}
	// crt.sh URL must be the fixed provider, never influenced by the query beyond the domain.
	if !strings.HasPrefix(seen["crt.sh/"], "https://crt.sh/?q=%25.example.com") {
		t.Fatalf("unexpected crt.sh url: %v", seen)
	}
}

func TestOSINTSubdomainsFallsBackToCertspotter(t *testing.T) {
	calls := 0
	c := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if strings.Contains(r.URL.Host, "crt.sh") {
			return &http.Response{StatusCode: 502, Body: io.NopCloser(strings.NewReader("bad gateway")), Header: make(http.Header), Request: r}, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`[{"dns_names":["*.a.example.com","b.example.com","evil.net"]}]`)), Header: make(http.Header), Request: r}, nil
	})}
	res, err := OSINTLookup(context.Background(), c, "subdomains", "example.com", 100)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("expected crt.sh+certspotter calls, got %d", calls)
	}
	if len(res.Items) != 2 || res.Items[0] != "a.example.com" || res.Items[1] != "b.example.com" {
		t.Fatalf("items=%v", res.Items)
	}
}

func TestOSINTWaybackParsesCDX(t *testing.T) {
	body := "https://example.com/a\nhttps://example.com/b\nhttps://example.com/a\n"
	res, err := OSINTLookup(context.Background(), fakeClient(200, body, nil), "urls", "example.com", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 2 {
		t.Fatalf("items=%v", res.Items)
	}
}

func TestOSINTPassiveDNS(t *testing.T) {
	body := `{"passive_dns":[{"hostname":"example.com","address":"1.2.3.4"},{"hostname":"www.example.com","address":"1.2.3.4"},{"hostname":"example.com","address":"5.6.7.8"}]}`
	res, err := OSINTLookup(context.Background(), fakeClient(200, body, nil), "passive_dns", "example.com", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 2 {
		t.Fatalf("items=%v", res.Items)
	}
}

func TestOSINTProviderErrorSurfaces(t *testing.T) {
	_, err := OSINTLookup(context.Background(), fakeClient(500, "oops", nil), "host_search", "example.com", 10)
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected provider error, got %v", err)
	}
}
