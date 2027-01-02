package codegraph

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCodegraphIndexAndQueries(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("app.js", `function login(user) { return query(user); }
function query(x) { return eval(x); }
app.get("/login", login);
`)
	write("main.go", `package main
func Handle(w http.ResponseWriter, r *http.Request) {
	http.HandleFunc("/api/login", Handle)
}
type User struct{}
`)
	write("app.py", `@app.post("/checkout")
def checkout(order_id):
    return os.system(order_id)
`)
	idx, err := IndexWorkspace(dir)
	if err != nil {
		t.Fatal(err)
	}
	syms, err := idx.Query("symbols", "login", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(syms.([]Symbol)) == 0 {
		t.Fatal("symbol query missed login")
	}
	callers, _ := idx.Query("callers", "query", 10)
	if len(callers.([]Call)) == 0 {
		t.Fatal("callers query missed query()")
	}
	callees, _ := idx.Query("callees", "login", 10)
	if len(callees.([]Call)) == 0 {
		t.Fatal("callees query missed login()")
	}
	routes, _ := idx.Query("routes", "/login", 10)
	rs := routes.([]Route)
	foundRoute := false
	for _, r := range rs {
		if r.Path == "/login" && strings.EqualFold(r.Method, "GET") {
			foundRoute = true
		}
	}
	if !foundRoute {
		t.Fatalf("routes query missed /login: %+v", rs)
	}
	routes, _ = idx.Query("routes", "/checkout", 10)
	rs = routes.([]Route)
	if len(rs) == 0 || !strings.EqualFold(rs[0].Method, "POST") {
		t.Fatalf("python route missed: %+v", rs)
	}
	sinks, _ := idx.Query("sinks", "", 50)
	if len(sinks.([]Sink)) < 2 {
		t.Fatalf("expected eval/system sinks, got %+v", sinks)
	}
	if _, err := idx.Query("bad", "", 1); err == nil {
		t.Fatal("expected bad action error")
	}
}
