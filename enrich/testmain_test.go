package enrich

import (
	"os"
	"testing"

	"github.com/syrex1013/ThreatX/db"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("enrich")
	os.Exit(m.Run())
}
