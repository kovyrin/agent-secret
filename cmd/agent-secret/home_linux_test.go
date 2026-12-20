package main

import (
	"bytes"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kovyrin/agent-secret/internal/audit"
)

func TestOmarchyHelp(t *testing.T) {
	var out bytes.Buffer
	if run([]string{"help"}, &out, &out) != 0 || !strings.Contains(out.String(), "1Password on Omarchy.") ||
		!strings.Contains(out.String(), "fresh Wayland approval") {
		t.Fatalf("unexpected Omarchy guidance: %s", out.String())
	}
}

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
