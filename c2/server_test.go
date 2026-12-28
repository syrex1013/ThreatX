package c2

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestListenerAuthRegisterTaskRoundTrip(t *testing.T) {
	l, err := NewListener("127.0.0.1:0", "tok-secret", EgressDirect)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := l.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	base := "http://" + addr

	// unauthenticated rejected
	resp, err := http.Post(base+"/register", "application/json", strings.NewReader(`{"implant_id":"i1"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d", resp.StatusCode)
	}

	do := func(method, path string, body any) *http.Response {
		t.Helper()
		var b []byte
		if body != nil {
			b, _ = json.Marshal(body)
		}
		req, _ := http.NewRequest(method, base+path, bytes.NewReader(b))
		req.Header.Set("X-C2-Token", "tok-secret")
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := do("POST", "/register", map[string]any{"implant_id": "i1", "hostname": "h", "os": "linux", "arch": "amd64"})
	r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatalf("register: %d", r.StatusCode)
	}
	if _, err := l.QueueTask("i1", "whoami", ""); err != nil {
		t.Fatal(err)
	}
	r = do("GET", "/task?implant_id=i1", nil)
	var task Task
	_ = json.NewDecoder(r.Body).Decode(&task)
	r.Body.Close()
	if task.Command != "whoami" || task.Status != "dispatched" {
		t.Fatalf("unexpected task: %+v", task)
	}
	r = do("POST", "/result", map[string]any{"id": task.ID, "implant_id": "i1", "output": "root"})
	r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatalf("result: %d", r.StatusCode)
	}
	tasks := l.Tasks()
	if len(tasks) != 1 || tasks[0].Status != "completed" || tasks[0].Output != "root" {
		t.Fatalf("tasks: %+v", tasks)
	}
	if got := l.Implants(); len(got) != 1 || got[0].ID != "i1" {
		t.Fatalf("implants: %+v", got)
	}
}

func TestEgressModeAndPayload(t *testing.T) {
	if err := ValidateEgressMode("bogus"); err == nil {
		t.Fatal("expected error for bogus mode")
	}
	art, err := GeneratePayload(PayloadSpec{ImplantID: "i1", Platform: "bash", Callback: "http://127.0.0.1:9000"}, "t")
	if err != nil {
		t.Fatal(err)
	}
	if len(art.SHA256) != 64 || !strings.Contains(art.Script, "127.0.0.1:9000") {
		t.Fatalf("bad payload: %+v", art)
	}
}
