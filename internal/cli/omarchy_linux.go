package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"

	"github.com/kovyrin/agent-secret/internal/audit"
	"github.com/kovyrin/agent-secret/internal/daemon/approval"
	"github.com/kovyrin/agent-secret/internal/daemon/broker"
	"github.com/kovyrin/agent-secret/internal/daemon/protocol"
	"github.com/kovyrin/agent-secret/internal/execwrap"
	"github.com/kovyrin/agent-secret/internal/opresolver"
	"github.com/kovyrin/agent-secret/internal/providerresolver"
	"github.com/kovyrin/agent-secret/internal/secretref"
)

const omarchyHelp = `agent-secret controls short-lived local access to 1Password on Omarchy (preview).

Commands:
  agent-secret doctor
  agent-secret exec --reason TEXT --account NAME --secret ALIAS=op://Vault/Item/field -- COMMAND [ARGS...]
  agent-secret exec --profile NAME [--only ALIAS] -- COMMAND [ARGS...]
  agent-secret exec --reason TEXT --env-file PATH -- COMMAND [ARGS...]
  agent-secret item describe --reason TEXT --account NAME op://Vault/Item
  agent-secret profile list | profile show NAME
  agent-secret version

Use --dry-run [--json] with exec to validate without prompting or fetching.
Set the account in the profile, OP_ACCOUNT or --account. Use --ttl for the
request deadline. Each request requires a fresh Wayland approval. No sessions,
approval reuse or Bitwarden. See docs/omarchy.md for setup and limitations.`

func (a App) RunOmarchy(ctx context.Context, args []string) int {
	return a.runOmarchy(ctx, args, zenityApprover{}, providerresolver.New(opresolver.NewDesktopPool(), nil))
}

func (a App) runOmarchy(ctx context.Context, args []string, approver approval.Approver, resolver broker.Resolver) int {
	cmd, err := a.Parser.Parse(args)
	if errors.Is(err, ErrHelpRequested) {
		a.stdoutln(omarchyHelp)
		return 0
	}
	if err != nil {
		a.stderrf("agent-secret: %v\n", err)
		return 2
	}
	switch cmd.Kind {
	case KindVersion:
		return a.runVersion(cmd)
	case KindProfileList:
		return a.runProfileList(cmd)
	case KindProfileShow:
		return a.runProfileShow(cmd)
	case KindDoctor:
		return a.omarchyDoctor(ctx, cmd.OutputJSON)
	case KindExec:
		if cmd.ExecRequest.ReuseOnly {
			a.stderrf("agent-secret: Omarchy requires fresh approval; --reuse-only is unavailable\n")
			return 2
		}
		for _, secret := range cmd.ExecRequest.Secrets {
			if secret.Ref.Provider != secretref.ProviderOnePassword {
				a.stderrf("agent-secret: Omarchy supports only 1Password refs\n")
				return 2
			}
		}
		if cmd.ExecDryRun {
			return a.runExecDryRun(cmd)
		}
	case KindItemDescribe:
	case KindHelp, KindAgentContext, KindSessionCreate, KindSessionList, KindSessionDestroy, KindWithSession,
		KindRepair, KindBitwarden, KindInstallCLI, KindSkillInstall, KindDaemonStart, KindDaemonStop,
		KindDaemonStatus, KindUpdateStatus, KindUpdateCheck:
		a.stderrf("agent-secret: %s is unavailable on Omarchy; see agent-secret help\n", cmd.Kind)
		return 2
	}
	code, err := a.omarchyRequest(ctx, cmd, approver, resolver)
	if err != nil {
		if errors.Is(err, broker.ErrSecretResolveFailed) || errors.Is(err, broker.ErrItemMetadataResolveFailed) {
			a.stderrf("agent-secret: 1Password request failed; check the account, reference and desktop SDK integration\n")
		} else {
			a.stderrf("agent-secret: %v\n", err)
		}
		return 1
	}
	return code
}

func (a App) omarchyRequest(ctx context.Context, cmd Command, approver approval.Approver, resolver broker.Resolver) (int, error) {
	log, err := audit.OpenDefault(nil)
	if err != nil {
		return 1, err
	}
	defer func() { _ = log.Close() }()
	b, err := broker.New(broker.Options{Approver: approver, Resolver: resolver, Audit: log})
	if err != nil {
		return 1, err
	}
	id, err := a.randomID("req")
	if err != nil {
		return 1, err
	}
	nonce, err := a.randomID("nonce")
	if err != nil {
		return 1, err
	}
	c := protocol.Correlation{RequestID: id, Nonce: nonce}
	if cmd.Kind == KindItemDescribe {
		req := cmd.ItemDescribeRequest.WithReceiptTime(b.Now())
		if err := req.ValidateForDaemon(); err != nil {
			return 1, err
		}
		payload, err := b.HandleItemDescribe(ctx, c, req)
		if err != nil {
			return 1, err
		}
		return 0, a.renderItemDescribe(cmd.ItemDescribeFormat, cmd.ItemDescribePrefix, payload.Item)
	}
	req := cmd.ExecRequest.WithReceiptTime(b.Now())
	if err := req.ValidateForDaemon(); err != nil {
		return 1, err
	}
	delivery, err := b.PrepareExecDelivery(ctx, c, req)
	if err != nil {
		return 1, err
	}
	if err := delivery.BeforeWrite(); err != nil {
		delivery.AbortBeforePayload()
		return 1, err
	}
	grant := delivery.CommitDelivered()
	return a.runApprovedChild(ctx, cmd, grant.Env, localAuditReporter{b, c}), nil
}

type localAuditReporter struct {
	broker      *broker.Broker
	correlation protocol.Correlation
}

func (r localAuditReporter) CommandStarted(ctx context.Context, pid int) error {
	return r.broker.ReportStarted(ctx, r.correlation, pid)
}

func (r localAuditReporter) CommandCompleted(ctx context.Context, result execwrap.Result) error {
	signal := ""
	if result.Signal != nil {
		signal = result.Signal.String()
	}
	return r.broker.ReportCompleted(ctx, r.correlation, result.ExitCode, signal)
}

const zenityPath = "/usr/bin/zenity"

func (a App) omarchyDoctor(ctx context.Context, jsonOutput bool) int {
	log, ok := a.auditLogDoctorCheck(ctx, jsonOutput)
	checks := []doctorCheck{log}
	check := func(name string, ready bool, hint string) {
		entry := doctorCheck{Name: name, Status: "ok"}
		if !ready {
			ok = false
			entry.Status, entry.Error = "failed", hint
		}
		checks = append(checks, entry)
		if !jsonOutput {
			a.stdoutf("%s: %s %s\n", name, entry.Status, entry.Error)
		}
	}
	check("wayland", os.Getenv("WAYLAND_DISPLAY") != "" && os.Getenv("XDG_RUNTIME_DIR") != "", "run from your Omarchy desktop")
	_, err := exec.LookPath(zenityPath)
	check("zenity", err == nil, "install zenity with pacman")
	_, err = os.Stat("/opt/1Password/libop_sdk_ipc_client.so")
	check("1password_sdk_library", err == nil, "install 1Password from the Omarchy menu")
	if jsonOutput {
		if err := a.writeJSON(doctorOutput{SchemaVersion: "1", OK: ok, Platform: "linux/" + runtime.GOARCH, Checks: checks}); err != nil {
			a.stderrf("agent-secret: %v\n", err)
			return 1
		}
	}
	if !ok {
		return 1
	}
	return 0
}

type zenityApprover struct{}

func (zenityApprover) Approve(ctx context.Context, p approval.ApprovalRequestPayload) (approval.Decision, error) {
	display, dir := os.Getenv("WAYLAND_DISPLAY"), os.Getenv("XDG_RUNTIME_DIR")
	if display == "" || dir == "" {
		return approval.Decision{}, errors.New("approval requires an Omarchy Wayland session")
	}
	cmd := exec.CommandContext(ctx, zenityPath, "--text-info", "--title=Agent Secret", "--width=680", "--height=480",
		"--font=Monospace 11", "--checkbox=I reviewed this request", "--ok-label=Approve once", "--cancel-label=Deny")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	// Zenity accepts environment overrides for its exit codes. Never inherit them.
	cmd.Env = []string{"GDK_BACKEND=wayland", "WAYLAND_DISPLAY=" + display, "XDG_RUNTIME_DIR=" + dir, "LANG=C.UTF-8", "PATH=/usr/bin"}
	cmd.Stdin = strings.NewReader(omarchyPrompt(p))
	err := cmd.Run()
	if ctx.Err() != nil {
		return approval.Decision{}, ctx.Err()
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return approval.Decision{}, nil
		}
		return approval.Decision{}, fmt.Errorf("%w: check Zenity and Wayland with agent-secret doctor", approval.ErrApproverLaunchFailed)
	}
	return approval.Decision{Approved: true}, nil
}

func omarchyPrompt(p approval.ApprovalRequestPayload) string {
	var text strings.Builder
	if p.Operation == approval.ApprovalOperationItemDescribe {
		text.WriteString("Inspect 1Password item metadata once\n")
	} else {
		text.WriteString("Share secrets with one command\n")
	}
	fmt.Fprintf(&text, "Request expires at %s (%.0f seconds)\n\n", p.ExpiresAt.Format("15:04:05 MST"), p.RequestTTLSeconds)
	if p.AllowMutableExecutable {
		text.WriteString("Warning: mutable executable allowed\n")
	}
	if p.OverrideEnv {
		fmt.Fprintf(&text, "Environment override enabled: %q\n", p.OverriddenAliases)
	}
	if len(p.CodeLoadingEnvironment) > 0 {
		fmt.Fprintf(&text, "Code-loading variables: %q\n", p.CodeLoadingEnvironment)
	}
	fmt.Fprintf(&text, "Reason     %q\nDirectory  %q\n", p.Reason, p.CWD)
	if p.Operation == approval.ApprovalOperationExec {
		fmt.Fprintf(&text, "Program    %q\nCommand    %q\n", p.ResolvedExecutable, p.Command)
	}
	fmt.Fprintf(&text, "\n1Password (%d requested)\n", len(p.Resources))
	for _, r := range p.Resources {
		fmt.Fprintf(&text, "Account    %q\nReference  %q", r.Account, r.Ref)
		if p.Operation == approval.ApprovalOperationExec {
			fmt.Fprintf(&text, "  →  %q", r.Alias)
		}
		text.WriteString("\n\n")
	}
	return text.String()
}
