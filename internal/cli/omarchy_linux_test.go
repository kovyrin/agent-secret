package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kovyrin/agent-secret/internal/audit"
	"github.com/kovyrin/agent-secret/internal/daemon/approval"
)

func TestOmarchyExec(t *testing.T) {
	const ref = "op://Example/Item/token"
	live := os.Getenv("AGENT_SECRET_TEST_OMARCHY_UI") == "1"
	for _, tc := range []struct {
		name    string
		approve bool
		want    int
		event   string
	}{
		{"deny", false, 1, "approval_denied"},
		{"approve", true, 17, "command_completed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("HOME", t.TempDir())
			var output bytes.Buffer
			app := NewApp(nil, &output, &output)
			var approver approval.Approver = &appApprover{decision: approval.Decision{Approved: tc.approve}}
			if live {
				// The approver built by omarchy-approver/scripts/build.
				approver = pairedApprover(t, "../../omarchy-approver/build/agent-secret-approver")
			}
			args := []string{"exec", "--account", "Work", "--reason", "Synthetic test: " + tc.name,
				"--secret", "OMARCHY_TEST=" + ref, "--", "/usr/bin/sh", "-c", `test "${#OMARCHY_TEST}" = 9 && exit 17; exit 18`}
			code := app.runOmarchy(t.Context(), args, approver, &appResolver{values: map[string]string{ref: "synthetic"}})
			if code != tc.want {
				t.Fatalf("exit %d: %s", code, output.String())
			}
			path, err := audit.DefaultPath()
			if err != nil {
				t.Fatal(err)
			}
			//nolint:gosec // G304: the audit file is under the temporary test HOME.
			log, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(log, []byte(tc.event)) || bytes.Contains(log, []byte("synthetic")) || strings.Contains(output.String(), "synthetic") {
				t.Fatal("missing audit event or disclosed value")
			}
			if !tc.approve && (bytes.Contains(log, []byte("secret_fetch")) || bytes.Contains(log, []byte("command_started"))) {
				t.Fatal("denial reached provider or child")
			}
		})
	}
}

func TestOmarchyItemDescribe(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	var output bytes.Buffer
	app := NewApp(nil, &output, &output)
	args := []string{"item", "describe", "--reason", "Inspect test fields", "--account", "Work", "op://Example/Item"}
	code := app.runOmarchy(t.Context(), args, &appApprover{decision: approval.Decision{Approved: true}}, &appResolver{})
	if code != 0 || !strings.Contains(output.String(), "op://Example/Item/token") {
		t.Fatalf("exit %d: %s", code, output.String())
	}
}

func TestOmarchyNoDesktop(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("WAYLAND_DISPLAY", "")
	var output bytes.Buffer
	app := NewApp(nil, &output, &output)
	args := []string{"exec", "--reason", "Test approval", "--account", "Work", "--secret", "OMARCHY_TEST=op://Example/Item/token", "--", "/usr/bin/true"}
	for _, tc := range []struct {
		flag    string
		want    int
		message string
	}{
		{"--dry-run", 0, "would spawn: false"},
		{"--reuse-only", 2, "--reuse-only"},
		{"", 1, "Wayland"},
	} {
		output.Reset()
		input := args
		if tc.flag != "" {
			input = append([]string{"exec", tc.flag}, args[1:]...)
		}
		if code := app.RunOmarchy(t.Context(), input); code != tc.want || !strings.Contains(output.String(), tc.message) {
			t.Fatalf("%s exit %d: %s", tc.flag, code, output.String())
		}
	}
}

func pairedApprover(t *testing.T, path string) nativeApprover {
	t.Helper()
	//nolint:gosec // G304: synthetic helper or opt-in local build.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return nativeApprover{path: path, digest: fmt.Sprintf("%x", sha256.Sum256(data))}
}

func TestNativeApproverIntegrity(t *testing.T) {
	dir := t.TempDir()
	body := `test "$1" = --check-health && test "$QML_DISABLE_DISK_CACHE" = 1 && test -z "$QT_PLUGIN_PATH"`
	t.Setenv("QT_PLUGIN_PATH", dir)
	writeExecutableBody(t, dir, "approver", body)
	n := pairedApprover(t, filepath.Join(dir, "approver"))
	if err := n.health(t.Context()); err != nil {
		t.Fatal(err)
	}
	writeExecutableBody(t, dir, "approver", "exit 0")
	if err := n.health(t.Context()); err == nil {
		t.Fatal("accepted replaced helper")
	}
}

func TestNativeApproverExpired(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "wayland-test")
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	_, err := pairedApprover(t, "/usr/bin/false").Approve(ctx, approval.ApprovalRequestPayload{})
	if !errors.Is(err, approval.ErrRequestExpired) {
		t.Fatalf("unexpected expiry: %v", err)
	}
}

func TestNativeApproverNeedsExplicitApproval(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "wayland-test")
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	p := approval.ApprovalRequestPayload{RequestID: "req_1"}
	for _, tc := range []struct {
		name, script string
		approved     bool
		fails        bool
	}{
		{"approved", "echo 'approved req_1'", true, false},
		{"bare exit 0", "exit 0", false, true},
		{"other request", "echo 'approved req_2'", false, true},
		{"denied", "exit 1", false, false},
		{"crashed", "kill -9 $$", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeExecutableBody(t, dir, "approver", "cat >/dev/null\n"+tc.script+"\n")
			path := filepath.Join(dir, "approver")
			decision, err := pairedApprover(t, path).Approve(t.Context(), p)
			if decision.Approved != tc.approved || (err != nil) != tc.fails {
				t.Fatalf("approved=%v err=%v", decision.Approved, err)
			}
		})
	}
}
