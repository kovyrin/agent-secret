# Omarchy preview

This branch targets a local, trusted Omarchy desktop, not a headless server.
[Omarchy ships an installer for 1Password][omarchy]. The [1Password SDK][sdk]
supports Linux desktop authorization over a Unix socket. The pinned Go SDK
uses cgo to load `/opt/1Password/libop_sdk_ipc_client.so` on this installation.
It needs an account name. The app grants access per process, so expect a
1Password prompt on each invocation.

The macOS daemon authenticates requests with Mach messages and checks signed
executables. Instead of weakening those checks, this preview runs the existing
broker once inside the CLI. It asks through `agent-secret-approver`, a small
Qt Quick dialog in `omarchy-approver/` that follows the Omarchy theme. The CLI
writes the request as JSON to its stdin and runs it with a fixed environment.
Approval is exit status 0 plus the line `approved <request_id>` on stdout;
anything else, including a crash, counts as a denial. No daemon,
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
sudo pacman -S --needed gcc cmake qt6-base qt6-declarative qt6-wayland qt6-svg
mise trust
mise install go
scripts/build-omarchy.sh
bin/agent-secret --help
AGENT_SECRET_TEST_OMARCHY_UI=1 mise exec -- go test -count=1 -v \
  ./internal/cli -run '^TestOmarchyExec$'
```

Choose **Deny** or press Escape on the first dialog. On the second, review
the request and choose **Approve once** or press Ctrl+Enter. Expect both cases
to pass.
This uses a synthetic provider in the test binary only. No configuration,
service or executable is installed by either build. Use `bin/agent-secret`
directly to avoid replacing your normal CLI. The build pins the approver's
SHA-256 in the CLI. Keep the matching binaries together and rebuild both
after changes. This check cannot protect against replacement of the CLI itself.
The preview uses the account's registered home directory for `HOME`, including
for the approved child, so an agent cannot redirect the audit log or theme.

## The approval dialog

The dialog floats at a fixed size and fits its content. Nothing is shortened:
long references, accounts, commands and folders wrap, and a reference moves
under its alias when the two do not fit on one line. It shows the program,
the agent's reason, each secret's alias and reference, the command and the
folder, and a countdown that drains with the request's lifetime. Cautions for
a mutable program, overridden variables, code-loading variables and six or
more secrets appear together above the secrets. Line breaks and invisible
characters in agent text show as escapes such as `\n`.

| Key | Action |
| --- | --- |
| Escape | Deny |
| Ctrl+Enter | Approve once |
| Arrows, Page Up, Page Down | Scroll a tall request |

Return and Space do nothing, so typing meant for another window cannot
approve. Approval is also ignored for the first 600 ms after the dialog
opens. Closing the window or letting the request expire denies it.

## Check the desktop integration

Install 1Password with **Super + Shift + /** or **Install → Service →
1Password**. Unlock it and enable **Settings → Developer → Integrate with
other apps** under 1Password SDKs. `doctor` checks the matching approver and
loads the dialog offscreen without accessing the vault. If it reports a
missing library, check the package layout with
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
share the log unredacted. Remove `bin/agent-secret` and
`bin/agent-secret-approver` to remove the preview.

[omarchy]: https://omarchy.org/manual/commercial-apps-services/
[sdk]: https://developer.1password.com/docs/sdks/desktop-app-integrations/
