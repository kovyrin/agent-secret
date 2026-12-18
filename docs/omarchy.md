# Omarchy preview

This branch targets a local, trusted Omarchy desktop, not a headless server.
[Omarchy ships an installer for 1Password][omarchy]. The [1Password SDK][sdk]
supports Linux desktop authorization over a Unix socket. The pinned Go SDK
uses cgo to load `/opt/1Password/libop_sdk_ipc_client.so` on this installation.
It needs an account name. The app grants access per process, so expect a
1Password prompt on each invocation.

The macOS daemon authenticates requests with Mach messages and checks signed
executables. Instead of weakening those checks, this preview runs the existing
broker once inside the CLI. Zenity's GTK text dialog reads request metadata
from stdin on Wayland and requires a checkbox before approval. No daemon,
sessions, reusable approvals, Bitwarden Keychain or macOS installer is involved.

This is a test build. Trust the invoking environment, local user, compositor
and input devices. A desktop dialog does not isolate you from malicious code
running as you or synthetic input. Only use disposable test data. As on macOS,
the approved child can disclose anything you give it. Keep values out of
arguments and reasons, which appear in the metadata audit log.

## Build and test without a vault

From a terminal inside Hyprland, run these commands in the checkout. Only
trust the mise configuration after reviewing it. You need the pinned Go
toolchain and a C compiler, not the macOS build tasks.

```bash
git fetch origin omarchy
git switch omarchy
sudo pacman -S --needed gcc zenity
mise trust
mise install go
CGO_ENABLED=1 mise exec -- go build -o bin/agent-secret ./cmd/agent-secret
bin/agent-secret --help
AGENT_SECRET_TEST_OMARCHY_UI=1 mise exec -- go test -count=1 -v \
  ./internal/cli -run '^TestOmarchyExec$'
```

Choose **Deny** on the first dialog. On the second, review the request,
check the box and choose **Approve once**. Expect both cases to pass.
This uses a synthetic provider in the test binary only. No configuration,
service or executable is installed by the Go build. Use `bin/agent-secret`
directly to avoid replacing your normal CLI.

## Check the desktop integration

Install 1Password with **Super + Shift + /** or **Install → Service →
1Password**. Unlock it and enable **Settings → Developer → Integrate with
other apps** under 1Password SDKs. `doctor` checks local prerequisites, not
vault access. If it reports a missing library, check the package layout with
`pacman -Ql 1password | grep libop_sdk_ipc_client`.

```bash
bin/agent-secret doctor
```

Set `OP_ACCOUNT` to the account name shown in 1Password and `TEST_REF` to a
test-only field reference, never the field value. In Bash:

```bash
read -rp 'Account name: ' OP_ACCOUNT
export OP_ACCOUNT
read -rp 'Disposable test field reference: ' TEST_REF
check_delivery() {
  bin/agent-secret exec "$@" --reason 'Check Omarchy delivery' \
    --secret "OMARCHY_TEST=$TEST_REF" -- \
    /usr/bin/sh -c 'test -n "$OMARCHY_TEST" && echo delivered'
}
check_delivery --dry-run
check_delivery
```

The dry run should show only metadata. Deny the real request first: expect
no 1Password prompt and no `delivered`. Run `check_delivery` again, approve
once, then verify the executable and account in 1Password before authorizing.
Expect `delivered` and exit code 0. Run it again to confirm a fresh prompt.
To test expiry, run `check_delivery --ttl 10s` and leave it unanswered.
Review events locally in `~/.local/state/agent-secret/audit.jsonl`. Do not
share the log unredacted. Remove `bin/agent-secret` to remove the preview.

[omarchy]: https://omarchy.org/manual/commercial-apps-services/
[sdk]: https://developer.1password.com/docs/sdks/desktop-app-integrations/
