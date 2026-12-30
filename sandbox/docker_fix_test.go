package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type dockerFixFake struct {
	mu         sync.Mutex
	calls      []string
	createSeen int
}

func (f *dockerFixFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+p)
	f.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && p == "/containers/create":
		f.mu.Lock()
		f.createSeen++
		n := f.createSeen
		f.mu.Unlock()
		if n == 1 {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"Conflict. The container name \"/threatx-egress-2\" is already in use by container \"old\"."}`))
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"new-egress-id"}`))
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodDelete && strings.HasPrefix(p, "/networks/"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/exec"):
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
	case r.Method == http.MethodPost && strings.HasPrefix(p, "/exec/") && strings.HasSuffix(p, "/start"):
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && strings.HasPrefix(p, "/exec/"):
		_ = json.NewEncoder(w).Encode(map[string]int{"ExitCode": 0})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newDockerFixBackend(t *testing.T, f *dockerFixFake) *DockerBackend {
	t.Helper()
	sock := shortDockerSock(t)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })
	return NewDockerBackend(DockerConfig{SocketPath: sock})
}

func TestDeleteRemovesWorkerBeforeNetwork(t *testing.T) {
	f := &dockerFixFake{}
	b := newDockerFixBackend(t, f)
	tc := seedTask(b, "t9", "worker-9", "proxy-9", "threatx-task-t9")
	if err := b.Delete(context.Background(), "t9"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	workerIdx, netIdx := -1, -1
	for i, c := range f.calls {
		if c == "DELETE /containers/worker-9" {
			workerIdx = i
		}
		if c == "DELETE /networks/threatx-task-t9" {
			netIdx = i
		}
	}
	if workerIdx < 0 || netIdx < 0 || workerIdx > netIdx {
		t.Fatalf("worker must be removed before network; calls=%v", f.calls)
	}
	if tc.workerID != "" || tc.proxyID != "" || tc.netName != "" {
		t.Fatalf("Delete left IDs: %+v", tc)
	}
}

func TestCreateContainerRetriesAfterStaleConflict(t *testing.T) {
	f := &dockerFixFake{}
	b := newDockerFixBackend(t, f)
	id, err := b.createContainer(context.Background(), "threatx-egress-2", map[string]any{"Image": "x"})
	if err != nil {
		t.Fatalf("createContainer: %v", err)
	}
	if id != "new-egress-id" || f.createSeen != 2 {
		t.Fatalf("id=%q createSeen=%d", id, f.createSeen)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	createIdx, deleteIdx := -1, -1
	for i, c := range f.calls {
		if c == "POST /containers/create" && createIdx < 0 {
			createIdx = i
		}
		if c == "DELETE /containers/threatx-egress-2" {
			deleteIdx = i
		}
	}
	if createIdx < 0 || deleteIdx < 0 || deleteIdx < createIdx {
		t.Fatalf("expected stale container delete before retry; calls=%v", f.calls)
	}
}
