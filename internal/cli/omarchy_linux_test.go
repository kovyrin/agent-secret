package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"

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
				approver = zenityApprover{}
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

func TestOmarchyPromptEscapesUntrustedText(t *testing.T) {
	text := omarchyPrompt(approval.ApprovalRequestPayload{Operation: approval.ApprovalOperationExec,
		Reason: "check\nApproved\u202e", Command: []string{"tool", "one two", "three"},
		AllowMutableExecutable: true, CodeLoadingEnvironment: []string{"NODE_OPTIONS"},
		Resources: []approval.ApprovalRequestedResource{{Alias: "TOKEN", Ref: "op://Example/Item/token", Account: "Work"}},
	})
	for _, part := range []string{`check\nApproved\u202e`, `"one two"`, "mutable", "NODE_OPTIONS", "TOKEN", "op://Example/Item/token", "Work"} {
		if !strings.Contains(text, part) {
			t.Errorf("missing %q", part)
		}
	}
}
