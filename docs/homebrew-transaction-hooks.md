# Homebrew transaction hooks

Homebrew 7 deprecates the Ruby `preflight`, `postflight`, and
`uninstall_preflight` DSL methods. Its replacement `*_steps` stanzas run in
separate sandboxed processes and cannot share an open file descriptor or a
Ruby transaction object across installation, uninstallation, and rollback.
See the [Homebrew Cask Cookbook][cookbook] and the implementation in
`Library/Homebrew/cask/dsl.rb` and
`Library/Homebrew/cask/artifact/install_steps.rb`.

Agent Secret holds an exclusive directory lease until Homebrew exits. Its
callbacks share that lease with the previously installed cask and update the
same transaction flags so that the original exit handler restores the updater.
Changing the stanza names or moving each callback to an independent command
would break this protocol.

The cask therefore registers Homebrew's existing flight-block artifacts
directly, without calling the deprecated DSL methods. This is a compatibility
adapter, not a migration to declarative steps. It does not suppress warnings
globally or change transaction behavior. It depends on Homebrew's Ruby artifact
API and must be replaced before Homebrew removes flight-block support.

The hook regression runs against the installed Homebrew loader and artifacts:

```sh
HOMEBREW_NO_AUTO_UPDATE=1 brew ruby scripts/release/test-homebrew-cask-hooks.rb
```

It rejects cask-load deprecations and exercises the hooks with a transaction
owned by an older cask, including the inherited CLI descriptor and updater
restoration flags. It uses temporary synthetic executables and does not change
the installed app or access secrets. The strict online cask audit runs it too.

[cookbook]: https://docs.brew.sh/Cask-Cookbook#stanza-flight_steps
