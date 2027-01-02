package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSimHashAndClusterOutliers(t *testing.T) {
	a := SimHash([]byte("alpha beta gamma delta"))
	b := SimHash([]byte("alpha beta gamma delta"))
	if a != b {
		t.Fatalf("identical bodies must have identical SimHash")
	}
	if SimHashDistance(a, SimHash([]byte("completely different body here"))) == 0 {
		t.Fatalf("different bodies should differ in SimHash")
	}
	base := BatchObservation{Status: 404, Size: 10, SimHash: SimHash([]byte("not found"))}
	obs := []BatchObservation{
		{Value: "1", Status: 404, Size: 10, SimHash: base.SimHash},
		{Value: "2", Status: 404, Size: 10, SimHash: base.SimHash},
		{Value: "42", Status: 200, Size: 1800, SimHash: SimHash([]byte(`{"id":42,"email":"a@b.c"}`)), JSONKeys: 2},
	}
	majority, clusters := ClusterOutliers(obs, &base)
	if majority == "" {
		t.Fatalf("majority key must be set")
	}
	if len(clusters) != 1 {
		t.Fatalf("want 1 outlier cluster, got %d: %+v", len(clusters), clusters)
	}
	cl := clusters[0]
	if cl.Status != 200 || cl.Count != 1 || len(cl.Samples) != 1 || cl.Samples[0] != "42" {
		t.Fatalf("unexpected outlier cluster: %+v", cl)
	}
	if !strings.Contains(cl.Delta, "status 404->200") || !strings.Contains(cl.Delta, "size +1790B") {
		t.Fatalf("delta missing status/size: %q", cl.Delta)
	}
}

func TestStripBoilerplate(t *testing.T) {
	html := `<!doctype html><html><head><title>Hi</title><style>.x{color:red}</style></head><body><div>Hello <b>world</b><script>alert(1)</script><svg><path/></svg><img src="data:image/png;base64,AAAA"></div></body></html>`
	got := StripBoilerplate("text/html", html)
	if strings.Contains(got, "alert") || strings.Contains(got, "color:red") || strings.Contains(got, "<") {
		t.Fatalf("boilerplate not stripped: %q", got)
	}
	if !strings.Contains(got, "Hello") || !strings.Contains(got, "world") {
		t.Fatalf("visible text lost: %q", got)
	}
	if strings.Contains(got, "AAAA") || strings.Contains(got, "data:image") {
		t.Fatalf("data URI not stripped: %q", got)
	}
}

func TestBatchProbeOutlierOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if id == "42" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"id":42,"email":"leak@example.com","role":"admin"}`))
			return
		}
		w.WriteHeader(404)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()
	res, err := BatchProbe(context.Background(), srv.Client(), BatchProbeRequest{
		URL: srv.URL + "/api/orders", Param: "id", Values: []string{"1", "2", "3", "42"},
	})
	if err != nil {
		t.Fatalf("BatchProbe: %v", err)
	}
	if res.Total != 4 || res.Baseline == nil || res.Baseline.Status != 404 {
		t.Fatalf("unexpected batch metadata: %+v", res)
	}
	if len(res.Clusters) != 1 {
		t.Fatalf("want 1 outlier cluster, got %d: %+v", len(res.Clusters), res.Clusters)
	}
	if res.Clusters[0].Status != 200 || len(res.Clusters[0].Samples) == 0 || res.Clusters[0].Samples[0] != "42" {
		t.Fatalf("unexpected cluster: %+v", res.Clusters[0])
	}
}
