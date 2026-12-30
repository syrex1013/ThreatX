package server

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

func TestUIEventsAuthenticationCommitAndReconnect(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	go s.uiEvents.listen(ctx, m.pg.DB)
	host := httptest.NewServer(http.HandlerFunc(s.streamUIEvents))
	defer host.Close()

	token, err := signJWTVersion(s.jwtKey, 0)
	if err != nil {
		t.Fatal(err)
	}
	request := func(token string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, host.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := host.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := request("")
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous status: %d", res.StatusCode)
	}
	connect := func() (*http.Response, *bufio.Scanner) {
		t.Helper()
		for {
			res := request(token)
			if res.StatusCode == http.StatusOK {
				reader := bufio.NewScanner(res.Body)
				if !reader.Scan() || reader.Text() != "event: resync" {
					res.Body.Close()
					t.Fatalf("expected resync: %s (%v)", reader.Text(), reader.Err())
				}
				return res, reader
			}
			res.Body.Close()
			if res.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("stream status: %d", res.StatusCode)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	first, firstRead := connect()
	defer first.Body.Close()
	second, secondRead := connect()
	defer second.Body.Close()
	if _, err := m.pg.Exec("DELETE FROM reports WHERE false"); err != nil {
		t.Fatal(err)
	}
	for i, reader := range []*bufio.Scanner{firstRead, secondRead} {
		for reader.Scan() {
			if strings.Contains(reader.Text(), `"reports"`) {
				break
			}
		}
		if !strings.Contains(reader.Text(), `"reports"`) {
			t.Fatal(fmt.Errorf("stream %d did not see reports invalidation: %v", i, reader.Err()))
		}
	}
	first.Body.Close()
	reconnected, _ := connect()
	reconnected.Body.Close()

	s.applyPasswordVersion(1)
	res = request(token)
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired session status: %d", res.StatusCode)
	}
}
