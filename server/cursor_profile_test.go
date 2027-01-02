package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/syrex1013/ThreatX/db"
)

func TestCursorProfileSaveHintEncrypted(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	pg := m.pg
	name := fmt.Sprintf("cursor-prof-%d", time.Now().UnixNano())
	body := `{"access_token":"synthetic-access-token","refresh_token":"synthetic-refresh-token"}`
	id, err := pg.SaveProfile(&db.LLMProfile{
		Name:   name,
		Format: "cursor",
		Model:  "default",
		APIKey: body,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	p, err := pg.ProfileByID(id)
	if err != nil || p == nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p.APIKeyHint, "cursor-oauth") {
		t.Fatalf("hint = %q", p.APIKeyHint)
	}
	b, _ := json.Marshal(p)
	if strings.Contains(string(b), "synthetic-access-token") {
		t.Fatal("list payload leaked token")
	}
	if p.APIKey != body {
		t.Fatal("round-trip credential mismatch")
	}
}