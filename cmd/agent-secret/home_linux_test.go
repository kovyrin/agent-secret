package main

import (
	"os/user"
	"path/filepath"
	"testing"

	"github.com/kovyrin/agent-secret/internal/audit"
)

func TestOmarchyHome(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", t.TempDir())
	if err := useDesktopHome(); err != nil {
		t.Fatal(err)
	}
	path, err := audit.DefaultPath()
	if err != nil || path != filepath.Join(u.HomeDir, ".local/state/agent-secret/audit.jsonl") {
		t.Fatalf("unexpected audit path %q: %v", path, err)
	}
}
