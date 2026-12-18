# Agent Secret

Agent Secret is a local macOS approval broker for coding-agent secrets. It lets
an agent request exact secret references, shows you a native approval
prompt with the command and reason, then injects approved values only into that
child process.

Website: <https://agent-secret.sh>

Testing on Omarchy? Follow the [Omarchy preview guide](docs/omarchy.md)
for the source build and a Wayland approval test without a live vault.

## Install

Requirements:

- macOS on Apple Silicon.
- At least one supported secret provider:
  - 1Password desktop app signed in, unlocked, and with Developer Tools
    integration enabled.
  - Bitwarden Secrets Manager with the official Bitwarden-signed `bws` CLI
    installed at `/opt/homebrew/bin/bws` or `/usr/local/bin/bws`, plus a local
    access token alias stored with Agent Secret.

Install the latest signed and notarized release with Homebrew:

```bash
brew tap kovyrin/agent-secret https://github.com/kovyrin/agent-secret
brew install --cask agent-secret
agent-secret skill-install
agent-secret doctor
```

Upgrade later with:

```bash
brew update
brew upgrade --cask agent-secret
```

The Homebrew cask installs `Agent Secret.app` into `/Applications` and links the
bundled `agent-secret` command into Homebrew's `bin` directory. `skill-install`
adds or repairs the bundled Codex skill symlink for the current user.

To install without Homebrew, download the DMG from the
[latest GitHub release](https://github.com/kovyrin/agent-secret/releases/latest).
Open the DMG, drag Agent Secret into Applications, then open the app's Settings
and choose **Install…** beside Command-line tool. Run `agent-secret skill-install`
to link the bundled Codex skill.

### App updates

Open Agent Secret and choose **Check for Updates**. You can also run
`agent-secret update check`. Background checks are on by default. To turn them
off, clear **Check for updates automatically**. Existing opt-outs and macOS
Login Items choices are preserved. Agent Secret asks before each installation
and waits
for pending approvals, running commands, and live sessions to finish.

Settings shows the app version and command-line tool status. **Run Diagnostics**
opens selectable results in a scrollable sheet. Closing Settings leaves the
background service and updater running independently.

`agent-secret update status` reports the actual installed app build. Homebrew
maintains its own receipt, which can show an older version after an in-app
update. Use `brew reinstall --cask agent-secret` for an explicit reinstall.
Upgrade once with your usual installation method to bring an older release
onto the in-app update path. Close any live sessions and finish commands in
every account using the app before this first upgrade or a manual replacement.
If you installed `0.1.0`, upgrade with Homebrew or check manually once to get
the default-on behavior. A previously saved opt-out stays off.

### Existing shell installations

The release installer remains available for existing shell-based setups.
Treat it as a maintenance operation and close active Agent Secret sessions
before running it.

<!-- markdownlint-disable MD013 -->

```bash
curl -fsSL https://github.com/kovyrin/agent-secret/releases/latest/download/install.sh | sh
```

<!-- markdownlint-enable MD013 -->

Then verify the install:

```bash
agent-secret doctor
```

The unattended installer copies `Agent Secret.app` into `/Applications`, installs
`~/.local/bin/agent-secret`, installs the bundled Codex skill at
`~/.agents/skills/agent-secret`, and runs diagnostics. If `~/.local/bin` is not
on your shell `PATH`, the installer prints a copy-pasteable command to add it.

## Enable 1Password SDK Integration

Agent Secret uses the 1Password desktop app SDK integration. In 1Password, open
`Settings -> Developer`, then under `Integrate with the 1Password SDKs` enable
`Integrate with other apps`. If the Developer section is hidden, enable
`Show 1Password Developer experience` first.

![1Password Developer settings with SDK integration enabled](docs/images/1password-sdk-integration.png)

## Enable Bitwarden Secrets Manager

Install the official `bws` CLI, then store a local token alias in the macOS
Keychain:

```bash
agent-secret bitwarden secrets-manager token install --alias work
```

The install command prompts for the token with hidden terminal input. For
scripts, pipe the token with `--from-stdin`.

Bitwarden refs use `bws://<secret-uuid>` or
`bws://<source-alias>/<secret-uuid>`. Project configs can define
`sources.bitwarden` entries to map source aliases to token aliases. Agent
Secret v1 supports official Bitwarden cloud endpoints only and invokes `bws`
with a temporary state-disabled config pinned to `https://vault.bitwarden.com`.
It does not resolve `bws` from the daemon `PATH`; helper binaries must be at a
fixed common path and either live under a stable system-owned path or be signed
by Bitwarden Inc.

## Quick Start

Run a command with an explicitly approved secret:

```bash
agent-secret exec --reason "Run Terraform plan" \
  --secret CLOUDFLARE_API_TOKEN=op://Example/Cloudflare/token \
  -- terraform plan
```

Use a project profile:

```bash
agent-secret exec --profile terraform-cloudflare -- terraform plan
```

Validate what an agent is about to request without prompting or running the
child:

```bash
agent-secret exec --dry-run --json --profile terraform-cloudflare -- terraform plan
```

Use an existing reusable approval without opening a new prompt:

```bash
agent-secret exec --reuse-only --profile terraform-cloudflare -- terraform plan
```

Approve a bounded multi-command session and run commands through the wrapper:

```bash
agent-secret session create --profile terraform-cloudflare --bind-parent \
  --max-reads 2 --json=compact
agent-secret with-session astok_123 --only CLOUDFLARE_API_TOKEN -- terraform plan
agent-secret with-session astok_123 \
  --only CLOUDFLARE_API_TOKEN,STATE_TOKEN \
  -- terraform apply
agent-secret session list
agent-secret session destroy asid_123
```

Keep the `session_token` returned by `session create` for `with-session`.
Use the `session_id` returned by `session create` or shown by `session list`
for inspection and cleanup. `session list` never shows session tokens.
Session tokens are accepted only from the approved requester process tree. Use
`--bind-parent` when a shell wrapper creates the session inside command
substitution and later calls `with-session` from the parent shell.
Advanced wrappers can use `--bind-ancestor N` up to `3`, but only ancestors of
the current `agent-secret` process are accepted. If wrapper depth varies across
different agents, repeat `--bind-ancestor-name NAME`; Agent Secret matches the
nearest eligible ancestor executable basename in the allowed set and does not
search arbitrary PIDs.

Inspect item metadata without revealing values:

```bash
agent-secret item describe "op://Example Infra/Database Credentials"
agent-secret item describe --format env-refs --prefix DATABASE \
  "op://Example Infra/Database Credentials"
```

Inspect the agent-facing CLI surface or project profiles:

```bash
agent-secret agent-context --json
agent-secret profile list --json
agent-secret profile show --json terraform-cloudflare
```

## What You Approve

The screenshots below show the native macOS UI with synthetic example data.
They follow your light or dark appearance.

### Command Approval

<!-- markdownlint-disable MD033 -->

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/approval-redesign/v1-dark.png">
  <img src="docs/images/approval-request.png" width="880"
    alt="Command approval with scope selector, countdown, and Allow/Deny">
</picture>

The approval UI shows the agent's stated reason, verified executable, command,
working directory, and requested provider/account scope. Click anywhere on a
resource row or the Request details label to expand it; a hover background
identifies the clickable area. Complete references and exact arguments remain
inspectable.

Commands default to **This run**. When reuse is available, selecting **Reuse**
updates the consequences and Allow button before submission. Reuse covers the
same command, folder, and secret scope until the deadline or total run limit;
both limits stay beside the actions.

The countdown and progress bar track the time left to approve, including time
already spent queued. Expired requests close automatically.

Secret values are never displayed in this UI. Approved processes receive values
as environment variables and may retain them after the approval or session ends.

### Session Approval

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/approval-redesign/v5-dark.png">
  <img src="docs/images/approval-redesign/v5-light.png" width="880"
    alt="Bound session approval with access duration and read limit">
</picture>

Sessions show the bound requester, time left to approve, access duration after
approval, and total read limit separately. Each read delivers the approved
environment once. Access ends when the duration or read limit is reached,
whichever comes first.

### Metadata Inspection

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/approval-redesign/v4-dark.png">
  <img src="docs/images/item-metadata-request.png" width="880"
    alt="Metadata approval for one item lookup, with no secret values returned">
</picture>

Metadata inspection has its own **Allow lookup** action. It returns item names
and field metadata without returning secret values.

<!-- markdownlint-enable MD033 -->

## Project Profiles

Projects can store reusable secret mappings in `agent-secret.yml` or
`.agent-secret.yml`. The file contains secret references and request metadata
only, never resolved values.

```yaml
version: 1
default_profile: terraform-cloudflare

profiles:
  terraform-cloudflare:
    reason: Terraform DNS management
    ttl: 10m
    session:
      bind: parent
    secrets:
      CLOUDFLARE_API_TOKEN: op://Example/Cloudflare/token
      STATE_TOKEN: op://Example/Terraform State/token
```

With `default_profile`, this works from the project directory:

```bash
agent-secret exec -- terraform plan
```

See [Configuration Reference](docs/configuration.md) for includes, account
precedence, env-file migration, and the full schema.

## Commands

- `agent-secret exec -- COMMAND [ARG...]`: run a command with approved secrets.
- `agent-secret session create|list|destroy`: manage bounded background-helper
  sessions.
- `agent-secret with-session SESSION_TOKEN -- COMMAND [ARG...]`: run one command
  with secrets from an approved session and requester process tree. Add
  `--only ALIAS[,ALIAS...]` to inject a per-command subset of the approved
  session bag.
- `agent-secret item describe REF`: inspect 1Password item fields without
  values.
- `agent-secret agent-context --json`: print a machine-readable command and
  config discovery schema for coding agents.
- `agent-secret profile list|show`: inspect project profiles without resolving
  values.
- `agent-secret doctor`: print non-secret setup diagnostics.
- `agent-secret repair`: inspect and repair Agent Secret background helper
  state.
- `agent-secret daemon status|start|stop`: run low-level daemon diagnostics.
- `agent-secret update status|check`: inspect the installed build or open the
  native update window.
- `agent-secret install-cli`: repair the command symlink for the current user
  and try to refresh the local background helper.
- `agent-secret skill-install`: repair the bundled coding-agent skill symlink.

Run `agent-secret --help` or `agent-secret exec --help` for the full command
reference.

## Security Model

Agent Secret is a local approval broker, not a sandbox. The approved child
process receives the secret in its environment and can use or leak it like any
other process with that value.

What Agent Secret does protect:

- Project configs and command flags carry `op://` or `bws://` references, not
  resolved values.
- The background helper fetches only secrets approved for the current request.
- Audit logs contain metadata only, not raw secret values.
- Reusable approvals are bounded by command, cwd, secret references, account or
  token alias, TTL, and use count.
- Reusable cached values are kept in Agent Secret's background helper memory and
  cleared when their scope is replaced, refreshed, expired, or when the helper
  stops.

Out of scope:

- Root, the kernel, a compromised macOS user session, a compromised provider
  app or helper, or a malicious approved child process.
- Hiding env vars from the operating-system APIs needed to launch the approved
  child process.
- Cross-platform secret management, silent update installation, credential helpers,
  file-descriptor delivery, arbitrary long-lived shells, or raw socket value
  reads.

Read [Threat Model](docs/threat-model.md) for the detailed model and review
ledger. Use the [Security Policy](SECURITY.md) for private vulnerability
reporting.

## Known Limitations

The launch build is intentionally narrow:

- macOS on Apple Silicon only.
- 1Password Desktop and Bitwarden Secrets Manager only; no other providers yet.
- Sessions are bounded by requester process tree or explicit ancestor binding,
  cwd, TTL, read count, aliases, background-helper memory, and
  `agent-secret with-session`. Named ancestor binding still matches only the
  current process ancestry; no arbitrary PID binding or long-lived interactive
  shells.
- No writing, updating, or rotating secrets yet.
- No GCP Secret Manager or GCP token minting support yet.
- No sandbox guarantee after you approve a child process.

## Uninstall

Uninstall the latest release:

<!-- markdownlint-disable MD013 -->

```bash
curl -fsSL https://github.com/kovyrin/agent-secret/releases/latest/download/uninstall.sh | sh
```

<!-- markdownlint-enable MD013 -->

By default, uninstall removes the app, command symlink, skill symlink, and known
application support files. It leaves `~/Library/Logs/agent-secret` audit logs in
place unless `AGENT_SECRET_REMOVE_AUDIT_LOGS=1` is set.

## Development

Use `mise` as the project toolchain entrypoint:

```bash
mise run setup
mise run lint
mise run build
mise run test:smoke
```

Install the current development build on this machine:

```bash
mise dev:install
```

The dev installer places the app in `~/Applications/Agent Secret.app` by
default and refreshes the CLI and skill symlinks. It is for local development;
use the release installer above for normal installs.

## Maintainer Notes

- Release notes come from [Changelog](CHANGELOG.md).
- The maintainer release checklist lives in
  [Release Process](docs/release-process.md).
- Release artifacts are GitHub Releases backed by signed and notarized macOS
  DMGs.
- Tag-triggered GitHub releases require production signing and notarization.

Local release-candidate artifact build:

```bash
scripts/release/build-release.sh v0.0.0-dev
```

## Documentation

- [Configuration Reference](docs/configuration.md)
- [Session E2E Validation](docs/session-e2e-validation.md)
- [Threat Model](docs/threat-model.md)
- [Release Process](docs/release-process.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)
