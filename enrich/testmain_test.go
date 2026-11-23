package enrich

import (
	"os"
	"testing"

	"sudex/db"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("enrich")
	os.Exit(m.Run())
}
