package agent

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/syrex1013/ThreatX/guard"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCooldownTransportRecordsWAFAndFailsClosed(t *testing.T) {
	const taskID = 987654
	policy := guard.DefaultCooldownPolicy()
	calls := 0
	rt := &cooldownTransport{taskID: taskID, base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		body := "normal page"
		status := 200
		if calls <= policy.WAFThreshold {
			body = "<html>Just a moment... cf-chl challenge</html>"
			status = 403
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})}
	req, _ := http.NewRequest("GET", "https://target.example/", nil)
	for i := 0; i < policy.WAFThreshold; i++ {
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	// Guard should now be cooling down this host: the next transport call fails
	// closed after the bounded 3s wait (not hammering the target).
	_, err := rt.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), "cooldown") {
		t.Fatalf("expected cooldown error, got %v", err)
	}
	if calls != policy.WAFThreshold {
		t.Fatalf("request was sent during cooldown: calls=%d", calls)
	}
}

func TestCooldownTransportPreservesLargeBody(t *testing.T) {
	large := strings.Repeat("A", 3*1024*1024) + "TAIL"
	rt := &cooldownTransport{base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(large)), Header: http.Header{}}, nil
	})}
	req, _ := http.NewRequest("GET", "https://target.example/", nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if len(b) != len(large) || !strings.HasSuffix(string(b), "TAIL") {
		t.Fatalf("large body truncated: got %d want %d", len(b), len(large))
	}
}

func TestCooldownTransportBoundedBody(t *testing.T) {
	rt := &cooldownTransport{base: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("hello")), Header: http.Header{}}, nil
	})}
	req, _ := http.NewRequest("GET", "https://target.example/", nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "hello" {
		t.Fatalf("body not preserved: %q", b)
	}
}
