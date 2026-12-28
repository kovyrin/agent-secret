# Changelog

<!-- markdownlint-disable MD024 -->

All notable changes to Agent Secret are recorded here.

This file follows the spirit of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses semantic
version numbers for public releases.

## Changelog Rules

- Add entries under the next pending release as work lands.
- Use clear, user-facing language. Mention implementation details only when
  they matter to an operator or integrator.
- Group entries under these headings when they apply: `Added`, `Changed`,
  `Fixed`, `Removed`, `Security`, and `Internal`.
- Use `Pending` for an unreleased version. Replace `Pending` with the release
  date in `YYYY-MM-DD` form as part of the release commit.
- GitHub release notes are copied from the matching version section in this
file before a release is published.

## [0.2.0] - 2026-12-28

### Added

- Approve 1Password access one command at a time on Omarchy. The native
  dialog follows your desktop theme and shows the resolved program, command,
  folder and requested fields before you decide.
- Use `exec` with profiles or env files, inspect fields with `item describe`
  and check your setup with `doctor`. Follow the
  [Omarchy source build guide](https://github.com/kovyrin/agent-secret/blob/v0.2.0/docs/omarchy.md).
  Sessions, approval reuse, Bitwarden and automatic updates remain macOS-only.

### Fixed

- Avoid Homebrew's deprecated cask hook methods while preserving the shared
  installation lock and updater recovery callbacks used during upgrades.

### Security

- Build with Go 1.26.12 for the `net/http` fix in GO-2026-7052.

## [0.1.3] - 2026-11-16

### Changed

- Replace the setup alert with a compact native Settings window showing the
  app version, command-line tool status, and update preferences, with diagnostics
  in a separate labeled section.
- Run diagnostics and installation actions asynchronously with time limits.
  Show their output in selectable, scrollable details.

### Fixed

- Keep Settings closed during login, service, and restored launches while
  preserving deliberate opens. Closing Settings leaves the broker and updater
  running independently.
- Keep background-update startup failures inline instead of opening an alert.

## [0.1.2] - 2026-11-16

### Security

- Authenticate each daemon request with a kernel audit token attached to a
  connection-specific Mach message. Reject buffered socket requests written
  before a client changes its program with `execve`, including requests that
  would otherwise match a reusable approval.
- Keep the accepted peer identity pinned through secret delivery and reject
  changes after audit writes.
- Show the exact values of inherited environment variables that can load code
  in the approval warning. Reject requests whose code-loading values exceed
  the prompt's display bound.

### Internal

- Derive the latest release version consistently in the release signing smoke
  test so a `Pending` changelog section does not break the check.
- Run the opt-in macOS socket identity regression explicitly in CI.
- Keep updater quiescence and CLI repair working when replacing a running
  older daemon with the authenticated 0.1.2 protocol.
- Limit update-feed promotion to the pinned Go toolchain and authenticate tool
  downloads, avoiding unnecessary development-tool downloads and GitHub rate
  limits during release publication.

## [0.1.1] - 2026-11-16

### Fixed

- Enable automatic update checks by default when no preference has been saved.
  Existing opt-outs and macOS background-item approval remain respected.
- Start background checks after installation, upgrade, or first use. Failed
  registration preserves the preference so a later launch can retry.
- Restore update checks after releasing the shell installer's installation
  lock, including when a failed replacement restores the previous app.

Every update installation still requires approval. To acquire this fix from
`0.1.0`, upgrade with Homebrew or use **Check for Updates** once.

## [0.1.0] - 2026-11-16

### Added

- Check for Agent Secret updates in the app. Optional background checks find
  new releases, and every installation requires approval.
- Use `agent-secret update status` to see the installed build and
  `agent-secret update check` to open the native updater.

### Changed

- Support signed update pilots at minor and major version boundaries.

### Security

- Authenticate update feeds and release archives. Updates wait for approvals,
  supervised commands, and live sessions before replacing the signed bundle.

## [0.0.34] - 2026-11-15

### Added

- Use Left and Right to select approval scope and Command-Return to approve
  the selected scope.

### Changed

- Replaced the macOS app and website icons with the new terminal prompt and
  asterisk design.

### Fixed

- Approval prompts take keyboard focus when they appear, so Escape denies the
  request without a click.

### Security

- Updated the pinned Go toolchain to 1.26.11 for standard-library security
  fixes, including [GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859).

### Internal

- Updated the Homebrew cask audit smoke test for Homebrew's tap trust checks.

## [0.0.33] - 2026-10-26

### Added

- Added optional approval metadata for the original request duration and
  session read limit, with compatibility for older approval clients and daemons.

### Changed

- Rebuilt native approval prompts with provider/account resource groups,
  expandable references, operation-specific consequences, and pinned decisions.
  Narrow screens use a stacked layout with scrollable request content.
- Commands default to one delivery; selecting reuse updates the Allow action
  and displays the original deadline and total run limit. Session prompts
  distinguish approval time from access duration and the session read limit.
- Added a deadline-based countdown progress bar with urgency text and colors.
  Queued requests retain their original lifetime; expired requests still close.
  Legacy daemons without timing metadata show the countdown without the bar.
- Updated README screenshots for command, session, and metadata approvals, with
  light/dark appearance and explanations of scope and access limits.

### Fixed

- Fixed session creation from terminal-launched agents when process inspection
  fails above an already verified binding ancestor, such as a root-owned login.
  Missing or ineligible binding targets still fail before approval.
- Removed the repeated approval countdown from the session consequence panel;
  the header retains the countdown beside the session's separate access limits.
- Restored the native shadow around approval windows and bright, opaque
  light-mode panels instead of OS-dependent gray sidebar and account fills.
- Made resource and request-detail disclosure rows clickable across the full
  label area, with hover feedback and an expanded/collapsed accessibility value.
- Corrected metadata approval footers and item details to describe a metadata
  lookup without implying environment injection.
- Kept simultaneous broad-scope, environment-printing, override, and mutable
  executable cautions visible together. Clarified that processes can retain
  values already delivered after access ends.

### Security

- Updated the pinned Go toolchain to 1.26.10 to include standard-library
  security fixes.

## [0.0.32] - 2026-08-06

### Fixed

- Prevented clicks on a truncated approval reason from painting the full text
  outside its card; text selection is now enabled only after explicitly
  expanding the reason.

## [0.0.31] - 2026-08-06

### Fixed

- Stabilized approval prompt geometry so the dialog no longer jumps after
  opening or shows a clipped shadow while SwiftUI finishes layout.

## [0.0.30] - 2026-08-06

### Changed

- Reworked the native approval prompt to show a verified session requester,
  aligned request metadata, expandable reasons and technical details, and an
  adaptive window that grows before introducing scrolling.
- Session prompts now show the approved access duration instead of counting
  down the request timeout, and approved sessions receive their full duration
  starting when approval succeeds.
- Release CI can now be dispatched directly when GitHub webhook delivery is
  unavailable.

## [0.0.29] - 2026-07-09

### Fixed

- Made the bundled `Contents/Resources/bin/agent-secret` a real signed CLI
  executable instead of a symlink to the hosted local-service helper, so user
  command symlinks and helper trust paths stay distinct after upgrades.
- Made `install-cli --force` preserve the public app-bundle CLI path even when
  launched through an older external symlink that resolves directly to the
  helper executable.
- Made `install-cli` fail setup when local-service activation fails, with a
  direct `agent-secret install-cli --force` recovery hint instead of leaving the
  next secret-backed command to fail later.
- Made `install-cli` refuse release apps running from mounted disk images, DMG
  verification temp directories, or app translocation before they can refresh
  local service state.
- Made `doctor` check the user command symlink and report stale helper-target
  symlinks as a local activation problem before checking 1Password integration.

## [0.0.28] - 2026-07-09

### Fixed

- Made `install-cli --force` preserve the app bundle's
  `Contents/Resources/bin/agent-secret` entry point instead of rewriting user
  command symlinks directly to the hosted background helper executable.
- Updated the pinned Go toolchain to `1.26.5` so release vulnerability checks
  use the standard library fix for GO-2026-5856.
- Replaced the CI `mise` action with a checksum-verified installer that retries
  transient GitHub release asset download failures and falls back to the GitHub
  release API.
- Passed the built-in Actions token to CI tool setup so `mise` tool resolution
  does not rely on unauthenticated GitHub API rate limits.

## [0.0.27] - 2026-06-30

### Fixed

- The native approval dialog now keeps decision buttons visible for grouped
  multi-secret requests and confines scrolling to the requested-secrets section.

## [0.0.26] - 2026-06-17

### Added

- Added `agent-secret session create --bind-parent` and `--bind-ancestor N` so
  shell wrappers can bind approved sessions to a stable ancestor process instead
  of the short-lived `agent-secret` process.
- Added repeatable `agent-secret session create --bind-ancestor-name NAME` for
  wrappers that can run under different agent executables while still binding
  only to the nearest matching ancestor process.
- Added profile config support for session binding with `session.bind: parent`,
  `session.bind: auto`, `session.bind: { ancestor: N }`, and
  `session.bind: { ancestor_name: NAME }` or
  `session.bind: { ancestor_names: [NAME, ...] }`.
- Added `--json=compact` for session create, list, and destroy output so shell
  wrappers can safely read one JSON object per line.

### Changed

- Session create/list JSON and approval prompts now include non-secret session
  binding metadata: binding mode, requested ancestor name, resolved ancestor
  depth, bound process, and creator process.
- Session `--max-reads` now accepts up to `100` successful `with-session`
  commands for longer approved workflows.
- Session process mismatch errors now include the bound process and requester
  process names, PIDs, and paths to make binding failures diagnosable.

## [0.0.25] - 2026-06-15

### Changed

- Added public FAQ guidance comparing Agent Secret's approval-broker model with
  Varlock and fnox.
- Expanded the release session E2E runbook to require multi-secret session
  validation and a detached process-tree replay rejection check before release.

### Fixed

- Reduced false session rejections when requester ancestry changes during
  validation by accepting a caller once the approved process-tree anchor has
  already been observed.
- Kept same-executable subshell anchor skipping intact even when an ineligible
  intermediate process appears between shell ancestors.
- Reduced false approver health-check failures on loaded machines by allowing
  more time for the native helper health probe to launch.

### Security

- Bound session token use to the process tree that created the approved
  session, so an unrelated same-user process cannot replay an observed
  `session_token` from the same working directory.

## [0.0.24] - 2026-06-14

### Fixed

- Made `agent-secret doctor` repair and retry the 1Password desktop integration
  check when a running helper stops because its app bundle was replaced during
  an upgrade, so post-upgrade diagnostics recover in one run.

## [0.0.23] - 2026-06-14

### Security

- Split bounded sessions into listable `session_id` values for management and
  secret `session_token` values for `with-session`, preventing active session
  resolve capabilities from being enumerated through `agent-secret session list`.
- Added `agent-secret session destroy --all` for clearing every active
  background-helper session without needing individual session IDs.

## [0.0.22] - 2026-06-10

### Fixed

- Made helper repair preserve `codesign` process-check output so a stale helper
  PID that disappears during signature verification is treated as a recoverable
  exited helper instead of an unrecoverable trust failure.

## [0.0.21] - 2026-06-10

### Fixed

- Improved diagnostics when a stale development CLI on `PATH` cannot trust an
  installed release background helper, pointing operators to refresh the command
  symlink with the release app's `install-cli --force`.

## [0.0.20] - 2026-06-10

### Fixed

- Made `agent-secret repair` self-heal a stale Agent Secret background helper
  from another install path instead of requiring manual process cleanup.

## [0.0.19] - 2026-06-09

### Added

- Added `agent-secret repair` as the user-facing recovery command for Agent
  Secret background helper and socket state.
- Added a non-secret background helper hello handshake so the CLI can identify
  the helper protocol, version, build, process, executable, team, and bundle
  before sending secret-bearing requests.

### Changed

- Normal commands now refresh trusted old or mismatched background helpers and
  retry the request path once instead of asking users to stop an old helper.
- `agent-secret doctor`, help output, docs, the website, and the bundled
  coding-agent skill now describe normal helper state as Agent Secret's
  background helper.

### Security

- Unexpected or untrusted background helper socket owners fail closed before any
  secret-bearing request is sent.

## [0.0.18] - 2026-06-09

### Added

- Added bounded session support with `agent-secret session create|list|destroy`
  and `agent-secret with-session` for multi-command workflows that keep values
  in background helper memory and inject them only into wrapped child processes.
- Added `agent-secret with-session --only` to inject a per-command subset of an
  approved session's aliases.
- Added metadata-only session audit events for create, resolve, and destroy.

### Changed

- Updated the configuration reference, bundled coding-agent skill, public
  website, and session E2E runbook links for bounded session workflows.

### Fixed

- Avoided 1Password desktop account discovery when parsing Bitwarden-only
  secret requests or invalid `exec` requests that can be rejected first.

## [0.0.17] - 2026-06-07

### Changed

- Added a public docs page for install, 1Password setup, Bitwarden Secrets
  Manager setup, project profiles, validation, troubleshooting, and FAQ.
- Updated the bundled coding-agent skill with Bitwarden Secrets Manager setup,
  `bws://` reference, source-selection, verification, and troubleshooting
  guidance.
- Updated the release checklist to require a bundled coding-agent skill audit
  whenever app functionality changes.

## [0.0.16] - 2026-06-07

### Added

- Added Bitwarden Secrets Manager v1 support with `bws://` refs, project
  `sources.bitwarden` config, Keychain-backed token aliases, and
  `agent-secret bitwarden secrets-manager token install|status|remove`.
- Added hidden interactive input for Bitwarden token install, while keeping
  `--from-stdin` for scripts.
- Added public website sitemap validation so deploy checks catch missing or
  non-canonical URLs before Google Search Console submission.

### Changed

- Updated the README, public website, privacy policy, terms, and threat model
  for 1Password plus Bitwarden provider support.
- Updated the public website sitemap metadata for the current launch page.

### Fixed

- Updated the checked-in Homebrew cask to the published `0.0.15` artifact so
  cask audit matches the latest release.

### Security

- Rejected custom Bitwarden `api_url` and `identity_url` settings in v1 so
  project config cannot redirect token-bearing `bws` requests.
- Hardened Bitwarden `bws` helper execution by removing daemon `PATH` and home
  directory fallback resolution, requiring stable or Bitwarden-signed helper
  paths, and passing only the access token and no-color flag to the helper
  environment.
- Hardened Bitwarden token storage for ad-hoc development builds by using one
  signed CLI/daemon helper executable so macOS Keychain partition checks cover
  both token install and daemon resolution.

## [0.0.15] - 2026-06-04

### Changed

- Updated the public website proof note to describe longer-term daily usage.
- Removed a redundant public website link to the limitations list.

### Security

- Hardened website deployment polling so the Cloudflare API token is fed to
  `curl` through standard input instead of being written to a temporary config
  file.
- Restored installer command-link hardening so preexisting symlink chains are
  refused unless `--force` replaces them with a direct link to the canonical
  bundled executable.

### Fixed

- Updated the checked-in Homebrew cask to the published `0.0.14` artifact so
  cask audit matches the latest release.
- Added Homebrew cask release verification so release operators can compare the
  published DMG checksum against `Casks/agent-secret.rb` before treating a
  release as complete.

### Internal

- Added non-secret smoke coverage for the Cloudflare `curl` token-handling
  contract and Homebrew cask audit so CI covers both release-adjacent paths.

## [0.0.14] - 2026-06-03

### Added

- Added a single website deployment script that validates public docs and site
  assets, enforces the Cloudflare Pages asset size limit, pushes `main`, polls
  the Pages deployment through Agent Secret, and verifies the live site.
- Added the public demo video to the product website launch page.
- Added a macOS VM validation runbook and UTM-based clean-install runner for
  release smoke testing with a dedicated 1Password guest account and test-only
  secret reference.

### Changed

- Updated the pinned Go toolchain to `1.26.4` and refreshed Go module
  dependencies.
- Tightened product website section spacing so main-page content no longer has
  oversized empty bands before and after every section.
- Refined the product website footer metadata layout.
- Reworded the product website install heading to keep the section direct and
  practical.
- Reworked the product website demo caption to describe the approval context
  instead of the recording length.

### Fixed

- Fixed the website deployment verifier so the `www` redirect check accepts
  Cloudflare HTTP/2 status lines, avoids `pipefail` false negatives in the
  root-page asset check, and reports the failed live subcheck while waiting.
- Fixed the tag-triggered release ancestry guard so it runs inside the trusted
  `main` checkout before building release artifacts, and aligned the release
  artifact job with the mise binary path installed by CI.
- Fixed the release installer upgrade path when an existing command symlink
  chain already resolves to the intended bundled `agent-secret` executable.

### Security

- Picked up Go standard library vulnerability fixes by moving the release
  toolchain from Go `1.26.3` to Go `1.26.4`.
- Updated the markdown lint toolchain lockfile to pick up the fixed
  `brace-expansion` release.
- Fixed pre-release hardening issues in audit-failure handling, explicit
  1Password account precedence, uninstall trust checks, and committed public
  documentation guardrails.
- Hardened release builds so production signing and notarization use an
  explicit trusted `mise` toolchain path, and release tag ancestry checks run
  from trusted `main` content.
- Kept the temporary 1Password SDK fork as a documented release exception
  because upstream SDK replacement still needs live desktop-integration proof
  before public release.
- Added an opt-in live 1Password Desktop fork-removal matrix and confirmed the
  temporary fork still passes a multi-account case that upstream `v0.4.0`
  fails.
- Bound implicit 1Password desktop accounts before approval, reusable grants,
  resolver calls, and secret cache keys; added default executable trust checks
  that reject mutable command paths unless the operator explicitly opts in.
- Hardened the native approval prompt so Return no longer approves by default,
  large grouped requests expose exact refs immediately, and approval actions
  stay after the scrollable request context.
- Bounded local resource use for approved secret fetches and project profile
  loading by using a fixed secret-resolution worker pool, rejecting oversized or
  non-regular profile config files, and capping profile include expansion.
- Hardened release-adjacent scripts and installer guidance by warning about
  stale `agent-secret` commands earlier on `PATH`, generating shell-safe zsh
  PATH setup, keeping Cloudflare API tokens out of `curl` process arguments,
  narrowing local secret-scan allowlists, copying git hooks instead of pointing
  Git at tracked hook files, and pinning SSH known hosts for UTM validation.

## [0.0.13] - 2026-05-27

### Added

- Added the final Agent Secret app icon to release builds and public website
  assets.
- Added the public launch website at `agent-secret.sh`, including install
  instructions, product screenshots, privacy policy, terms of service, sitemap,
  robots.txt, and Cloudflare Pages headers.
- Added a public launch plan for coordinating release, Homebrew, website,
  content, and announcement work.
- Added repository-wide Agent Secret configuration for Cloudflare Pages deploy
  operations.

### Changed

- Updated README, security, configuration, threat-model, PRD, and distribution
  docs for the public launch positioning and current 1Password-only macOS scope.
- Reworked the public website copy and layout around the real approval flow,
  local-only privacy model, security boundary, and Homebrew install path.

### Fixed

- Fixed Cloudflare Pages Git deployments by correcting the project build watch
  paths and documenting the deployment status in the launch plan.
- Prevented Cloudflare response transforms from rewriting code samples on the
  public website.
- Ignored local Claude worktree artifacts so generated scratch work does not
  appear in release status checks.

## [0.0.12] - 2026-05-11

### Added

- Added `agent-secret agent-context --json` for coding agents that need a
  machine-readable summary of commands, flags, output formats, config
  discovery, and available project profiles.
- Added JSON output for `doctor`, `daemon status|start|stop`, `version`,
  `install-cli`, and `skill-install`.
- Added `agent-secret profile list|show` to inspect resolved project profiles
  without resolving or printing secret values.
- Added `agent-secret exec --dry-run --json` to validate an exec request
  without starting the daemon, prompting for approval, resolving values, or
  spawning the child command.
- Added `agent-secret exec --reuse-only` for no-prompt execution that uses an
  existing matching reusable approval or fails without opening a new approval
  prompt.
- Added a Homebrew cask so users can install and upgrade Agent Secret with
  Homebrew while still using the signed and notarized GitHub Release DMG.

### Changed

- CLI validation errors now include valid choices or examples for unknown
  commands, unknown subcommands, invalid item metadata formats, invalid aliases,
  and malformed `--secret` mappings.

### Fixed

- Release builds now handle relative `--output` directories when writing
  `checksums.txt`.

## [0.0.11] - 2026-05-10

### Changed

- Agent Secret no longer shells out to the 1Password CLI for account discovery.
  When no account override is configured, it selects the default personal
  1Password desktop account, falling back to the only active desktop account for
  single-account users, without requiring `op`.

### Fixed

- Single-account approvals and diagnostics no longer expose 1Password account
  names or IDs when the user has not configured an explicit account.

## [0.0.10] - 2026-05-10

### Changed

- Release artifacts now include stamped `install.sh` and `uninstall.sh`
  bootstrap scripts, so public install docs can use a simple `curl | sh`
  command without manual version discovery or environment variables.
- The macOS setup app now always shows neutral PATH setup guidance after
  installing the command-line tool instead of relying on the Finder-launched
  app environment to detect the user's Terminal PATH.

## [0.0.9] - 2026-05-08

### Fixed

- The release installer and uninstaller now tolerate default user paths such as
  `~/.local/bin` when a dotfiles-managed parent symlink resolves inside the
  user's home directory.

## [0.0.8] - 2026-05-08

### Added

- `agent-secret --version` now prints the installed CLI version.
- `agent-secret item describe` now performs approval-gated, secret-safe
  1Password item metadata inspection, including text, JSON, and env-ref output
  modes for discovering available field refs without printing values.

### Changed

- The approval app now immediately denies requests while the Mac is locked
  instead of waiting for human approval that cannot happen.
- The approval dialog now maps Esc to Deny and Enter to Allow once.
- The approval dialog now emphasizes the request reason before command,
  project, scope, and secret details.
- The approval dialog now uses a warm reason highlight to make the access
  rationale stand apart from requested secret details.
- The approval dialog now emphasizes the item and field portions of displayed
  1Password references.

### Fixed

- Local development installs now report a changelog-aligned dev version with
  git revision, and bundle builds fail when the requested version does not
  match the latest `CHANGELOG.md` section.
- Secret refs copied from 1Password for built-in personal vaults now resolve
  when the desktop app and SDK disagree on whether the vault is named Employee,
  Personal, or Private.
- Profile commands that resolve multiple 1Password refs no longer fail because
  a stale cached 1Password desktop SDK client reports `invalid client id` or
  `no vault matched` while `agent-secret doctor` still looks healthy.
- Long-running daemon sessions can now resolve secrets from different
  1Password desktop accounts in one process instead of reusing the first
  account selected by the SDK.
- The approval dialog now expands on taller displays and avoids showing an
  internal scrollbar when the full request can fit.

### Internal

- Documented the temporary 1Password SDK fork, its removal criteria, and the
  package boundary that keeps SDK access contained in `internal/opresolver`.
- Local and CI release builds now default to `_dist/` so generated app bundles
  stay out of Go package discovery.

## [0.0.7] - 2026-05-05

### Added

- Added public release security policy, contribution stance, and a dated
  security-boundary review for the current macOS release candidate.

### Changed

- `agent-secret exec` no longer rejects current-user-writable developer tools
  such as mise-installed commands before approval.
- The README now states the current support boundaries and limitations for the
  initial macOS Apple Silicon release.

### Fixed

- The daemon now retires when the installed daemon executable is replaced, and
  `agent-secret exec` retries once so the command uses the upgraded daemon.
- The daemon now refreshes a cached 1Password desktop SDK client after a stale
  client reports that no vault matched an otherwise valid approved ref.
- The daemon now keeps the owning 1Password SDK client alive for cached desktop
  resolvers, preventing later `invalid client id` failures.
- `agent-secret doctor` now reports and checks the 1Password account from the
  discovered project config when one is present.

## [0.0.6] - 2026-05-04

### Fixed

- Account selection is now bound into each `agent-secret exec` request, so
  `--account`, project config changes, and account environment variables take
  effect even when the per-user daemon is already running.
- With no explicit account, `agent-secret` now attempts local account
  autodetection before falling back to its built-in account default.
- The unattended installer now runs post-install diagnostics with the caller's
  original `PATH`, allowing diagnostics to see the same `op` command as the
  user's shell.

## [0.0.5] - 2026-05-04

### Fixed

- The unattended installer now completes even when post-install diagnostics
  report that 1Password desktop integration is not configured yet.

## [0.0.4] - 2026-05-04

### Fixed

- The unattended installer no longer requires Xcode or Command Line Tools for
  `xcrun stapler validate`; release notarization remains verified by CI and
  Gatekeeper.

## [0.0.3] - 2026-05-04

### Fixed

- The setup app now renders the shell PATH command in a dark selectable
  monospace block instead of plain alert text.

## [0.0.2] - 2026-05-04

Follow-up macOS install UX release for clean-machine CLI setup.

### Fixed

- The setup app now finishes command-line tool installation with a one-button
  confirmation instead of returning to the original setup dialog.
- `agent-secret install-cli` now warns when the installed command directory is
  not on `PATH` and shows a zsh one-liner for a clean macOS shell.
- The unattended installer now bases that warning on the caller's original
  `PATH`, not on the installer's sanitized tool `PATH`.

## [0.0.1] - 2026-05-04

Initial macOS-first release for installing and dogfooding Agent Secret as one
local app, CLI, daemon, and bundled coding-agent skill.

### Added

- Local `agent-secret exec` command for running a bounded child process with
  approved 1Password-backed secrets injected into its environment.
- Per-user daemon with private socket storage, peer credential checks, trusted
  CLI binding, and JSONL metadata audit logs.
- Native macOS approval app for reviewing requested secret references, command
  context, account scope, reuse policy, and approval or denial decisions without
  displaying secret values.
- 1Password SDK resolver support with project config, profile-level account
  selection, per-secret account overrides, and opt-in live integration tests.
- Environment-file support for wrapping dotenv-style commands without
  printing raw secret values.
- Reusable approval windows with bounded use counts and short cache lifetimes.
- CLI commands for installing the command shim and bundled agent skill:
  `agent-secret install-cli` and `agent-secret skill-install`.
- Unified `Agent Secret.app` bundle containing the setup UI, CLI binary, daemon
  helper app, app icon, and bundled `agent-secret` coding-agent skill.
- Root `install.sh` and `uninstall.sh` scripts for unattended macOS install,
  upgrade, and removal flows.
- Local and CI release artifact builder for macOS DMGs plus `checksums.txt`.
- Developer ID signing, App Store Connect notarization, stapling, and
  Gatekeeper verification for release DMGs and the app bundle inside them.
- Apple Silicon-only release artifacts for the initial public macOS release.
- Release process documentation that uses this changelog as the source for
  GitHub release notes.

### Security

- Secret values are kept out of help output, approval UI logs, audit records,
  test output, and release documentation.
- Release signing credentials are loaded from GitHub Actions secrets into a
  temporary CI keychain that is deleted after the release artifact job.

### Fixed

- Native approval decisions stay alive long enough to submit after the approval
  window closes.
