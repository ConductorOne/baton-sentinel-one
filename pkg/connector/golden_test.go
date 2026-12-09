package connector

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

var goldenFlagOff = filepath.Join("testdata", "sync_flag_off.golden.json")

// TestSyncFlagOffGolden pins the legacy (use-rbac=false) sync output.
// Regenerate with UPDATE_GOLDEN=1 go test ./pkg/connector -run TestSyncFlagOffGolden.
func TestSyncFlagOffGolden(t *testing.T) {
	ctx := context.Background()
	srv := newRBACFixtureServer(t)
	out := runSync(t, ctx, newTestSyncers(t, ctx, srv.URL, false))

	got, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')

	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(goldenFlagOff), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenFlagOff, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}

	want, err := os.ReadFile(goldenFlagOff)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if string(want) != string(got) {
		t.Errorf("flag-off sync output differs from golden file %s; got:\n%s", goldenFlagOff, got)
	}
}
