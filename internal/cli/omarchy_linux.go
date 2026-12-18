package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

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
	return a.runOmarchy(ctx, args, nativeApprover{}, providerresolver.New(opresolver.NewDesktopPool(), nil))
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
	err := nativeApprover{}.health(ctx)
	check("approver", err == nil, "check Qt dependencies and rebuild both binaries with scripts/build-omarchy.sh")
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

// nativeApprover asks through agent-secret-approver, a Qt Quick dialog that
// follows the Omarchy theme. It reads the request as JSON on stdin. Only exit
// status 0 together with the line "approved <request_id>" approves; a crash,
// a bare exit 0 or any other output is never taken as approval.
type nativeApprover struct {
	path, digest string
}

// Set by scripts/build-omarchy.sh. An unpaired CLI cannot approve requests.
var approverSHA256 string //nolint:gochecknoglobals // Set once at link time.

func (n nativeApprover) health(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return n.run(ctx, nil, io.Discard, "offscreen")
}

func (n nativeApprover) run(ctx context.Context, input io.Reader, output io.Writer, platform string) error {
	if n.path == "" {
		self, err := os.Executable()
		if err != nil {
			return err
		}
		n.path = filepath.Join(filepath.Dir(self), "agent-secret-approver")
		n.digest = approverSHA256
	}
	f, err := os.OpenFile(n.path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("invalid approver file")
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != n.digest {
		return errors.New("unmatched approver build")
	}
	// Execute the open file, so replacing the directory entry after verification cannot redirect approval.
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3")
	if platform == "offscreen" {
		cmd.Args = append(cmd.Args, "--check-health")
	}
	cmd.ExtraFiles = []*os.File{f}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Env = []string{"QT_QPA_PLATFORM=" + platform, "QML_DISABLE_DISK_CACHE=1",
		"WAYLAND_DISPLAY=" + os.Getenv("WAYLAND_DISPLAY"), "XDG_RUNTIME_DIR=" + os.Getenv("XDG_RUNTIME_DIR"),
		"HOME=" + os.Getenv("HOME"), "HYPRLAND_INSTANCE_SIGNATURE=" + os.Getenv("HYPRLAND_INSTANCE_SIGNATURE"),
		"LANG=C.UTF-8", "PATH=/usr/bin"}
	cmd.Stdin, cmd.Stdout = input, output
	return cmd.Run()
}

func (n nativeApprover) Approve(ctx context.Context, p approval.ApprovalRequestPayload) (approval.Decision, error) {
	display, dir := os.Getenv("WAYLAND_DISPLAY"), os.Getenv("XDG_RUNTIME_DIR")
	if display == "" || dir == "" {
		return approval.Decision{}, errors.New("approval requires an Omarchy Wayland session")
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return approval.Decision{}, err
	}
	var stdout bytes.Buffer
	err = n.run(ctx, bytes.NewReader(payload), &stdout, "wayland")
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || (!p.ExpiresAt.IsZero() && !time.Now().Before(p.ExpiresAt)) {
		return approval.Decision{}, approval.ErrRequestExpired
	}
	if ctx.Err() != nil {
		return approval.Decision{}, ctx.Err()
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return approval.Decision{}, nil
		}
		return approval.Decision{}, fmt.Errorf("%w: check the approver and Wayland with agent-secret doctor", approval.ErrApproverLaunchFailed)
	}
	if stdout.String() != "approved "+p.RequestID+"\n" {
		return approval.Decision{}, fmt.Errorf("%w: the approver gave no explicit approval", approval.ErrApproverLaunchFailed)
	}
	return approval.Decision{Approved: true}, nil
}
