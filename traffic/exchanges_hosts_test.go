package traffic

import (
	"context"
	"testing"
)

func TestExchangesForHostsBoundsAndFilters(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	rows := []struct {
		id, host, url string
		ts            int64
	}{
		{"old", "target.test", "https://target.test/a", 100},
		{"match-1", "target.test", "https://target.test/api/one", 500},
		{"match-2", "target.test", "https://target.test/api/two", 400},
		{"other", "other.test", "https://other.test/api/one", 600},
	}
	for _, r := range rows {
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,'GET','/','https://x/',200,'text/plain',0,0,'')`, r.id, r.ts, r.host); err != nil {
			t.Fatal(err)
		}
	}
	got, err := tr.ExchangesForHosts(context.Background(), []string{"target.test"}, 300, 600, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "match-1" || got[1].ID != "match-2" {
		t.Fatalf("got %+v", got)
	}
	got, err = tr.ExchangesForHosts(context.Background(), []string{"TARGET.TEST", "target.test"}, 0, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "match-1" {
		t.Fatalf("limit/dedupe got %+v", got)
	}
}
