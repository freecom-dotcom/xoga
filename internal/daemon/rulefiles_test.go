package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCheckRuleFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "routes.toml")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path string
		ok         bool
	}{
		{"disabled", "", true},
		{"present", file, true},
		{"missing directory", filepath.Join(dir, "node59", "routes.toml"), false},
		{"directory", dir, false},
	} {
		if err := checkRuleFile(tc.path); (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
