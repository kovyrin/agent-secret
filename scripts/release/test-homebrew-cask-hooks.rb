# frozen_string_literal: true

# Run with `brew ruby scripts/release/test-homebrew-cask-hooks.rb`.
require "English"
require "cask/cask_loader"
require "stringio"
require "tmpdir"

path = Pathname(__dir__).join("../../Casks/agent-secret.rb").expand_path
diagnostics = StringIO.new
original_stderr = $stderr
begin
  $stderr = diagnostics
  cask = Cask::CaskLoader::FromPathLoader.new(path).load(config: nil)
ensure
  $stderr = original_stderr
end
raise "Cask loading emitted deprecation warnings: #{diagnostics.string}" if diagnostics.string.include?("deprecated")

hooks = cask.artifacts.grep(Cask::Artifact::AbstractFlightBlock)
expected = [:preflight, :uninstall_preflight, :postflight]
raise "Transaction hooks changed" if hooks.flat_map { |hook| hook.directives.keys }.sort != expected.sort

Dir.mktmpdir("agent-secret-cask-hooks-") do |directory|
  appdir = Pathname(directory)
  cask.config = Cask::Config.new(explicit: { appdir: appdir })
  host = appdir/"Agent Secret.app"
  updater = host/"Contents/Library/LoginItems/AgentSecretUpdater.app"
  cli = host/"Contents/Resources/bin/agent-secret"
  executable = host/"Contents/MacOS/Agent Secret"
  updater.mkpath
  cli.dirname.mkpath
  executable.dirname.mkpath
  cli.write(<<~RUBY)
    #!#{RbConfig.ruby}
    abort "wrong operation" unless ARGV == ["__agent-secret-cask-postflight"]
    lease = File.for_fd(3)
    abort "missing inherited writer lease" unless lease.stat.directory? && lease.flock(File::LOCK_EX | File::LOCK_NB)
  RUBY
  cli.chmod(0755)
  executable.write("#!/bin/sh\nprintf 'enabled\\n'\n")
  executable.chmod(0755)

  # An installed older cask owns this transaction and its at_exit handler.
  # New callbacks must reuse its descriptor and update the same flags.
  File.open(appdir) do |lease|
    raise "Could not acquire fixture lease" unless lease.flock(File::LOCK_EX | File::LOCK_NB)

    transaction = { path: File.realpath(appdir), lease: lease, restore_updater: false, uninstalling: false }
    Thread.current.thread_variable_set(:agent_secret_installation, transaction)
    begin
      hooks.find { |hook| hook.directives.key?(:preflight) }.install_phase
      hooks.find { |hook| hook.directives.key?(:uninstall_preflight) }.uninstall_phase
      raise "Uninstall did not share transaction state" unless transaction[:uninstalling]
      raise "Uninstall did not arrange updater restoration" unless transaction[:restore_updater]

      transaction[:restore_updater] = false
      hooks.find { |hook| hook.directives.key?(:postflight) }.install_phase
      raise "Install did not arrange updater restoration" unless transaction[:restore_updater]

      shared = Thread.current.thread_variable_get(:agent_secret_installation)
      raise "Existing transaction was replaced" unless shared.equal?(transaction)
      raise "Writer lease closed before transaction exit" if lease.closed?

      File.open(appdir) do |contender|
        raise "Writer lease released before transaction exit" if contender.flock(File::LOCK_EX | File::LOCK_NB)
      end
    ensure
      Thread.current.thread_variable_set(:agent_secret_installation, nil)
    end
  end
end

[:install, :uninstall, :failed_install].each do |operation|
  expected_status = if operation == :failed_install
    1
  else
    0
  end
  Dir.mktmpdir("agent-secret-cask-lifecycle-") do |directory|
    appdir = Pathname(directory)/"Applications"
    appdir.mkpath
    home = Pathname(directory)/"home"
    (home/".local/bin").mkpath
    (home/".agents/skills").mkpath
    host = appdir/"Agent Secret.app"
    marker = appdir/".agent-secret-update"
    matching_link = home/".local/bin/agent-secret"
    unrelated_link = home/".agents/skills/agent-secret"
    matching_link.make_symlink(host/"Contents/Resources/bin/agent-secret")
    unrelated_link.make_symlink("/unrelated/skill")

    reader, writer = IO.pipe
    child = fork do
      reader.close
      ENV["HOME"] = home.to_s
      cask.config = Cask::Config.new(explicit: { appdir: appdir })
      if operation == :uninstall
        hooks.find { |hook| hook.directives.key?(:uninstall_preflight) }.uninstall_phase
      else
        hooks.find { |hook| hook.directives.key?(:preflight) }.install_phase
      end
      raise "Missing transaction marker" unless marker.file?

      File.open(appdir) do |contender|
        raise "Transaction did not hold writer lease" if contender.flock(File::LOCK_EX | File::LOCK_NB)
      end
      writer.write("checked")
      writer.close
      exit(expected_status)
    end
    writer.close
    checked = reader.read
    reader.close
    Process.wait(child)
    raise "Unexpected #{operation} status: #{$CHILD_STATUS}" if $CHILD_STATUS.exitstatus != expected_status
    raise "#{operation} did not reach the simulated exit" if checked != "checked"
    raise "Incorrect #{operation} recovery marker" if marker.exist? != (operation == :failed_install)
    raise "Incorrect uninstall CLI link cleanup" if matching_link.symlink? != (operation != :uninstall)
    raise "Unrelated skill link removed" unless unrelated_link.symlink?

    File.open(appdir) do |lease|
      raise "Writer lease survived Homebrew exit" unless lease.flock(File::LOCK_EX | File::LOCK_NB)
    end
  end
end

puts "test-homebrew-cask-hooks: ok"
