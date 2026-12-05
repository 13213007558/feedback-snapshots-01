# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative 'helper'

require 'json'
require 'fileutils'
require 'tmpdir'

# Recording handler doubles used by the approval integration tests. They
# implement the Rackup::Handler contract (self.run(app, **options)) without
# opening a socket. They live under Rackup::Handler so their canonical class
# names can be used as approval identities.
module ApprovalSpecDoubles
  module_function

  def calls
    @calls ||= []
  end

  def reset!
    @calls = []
  end
end

class Rackup::Handler::ApprovalSpecAllowed
  def self.run(app, **options)
    ApprovalSpecDoubles.calls << { handler: :allowed, app: app, options: options }
    nil
  end

  def self.shutdown
  end
end

class Rackup::Handler::ApprovalSpecBlocked
  def self.run(app, **options)
    ApprovalSpecDoubles.calls << { handler: :blocked, app: app, options: options }
    nil
  end

  def self.shutdown
  end
end

# A handler whose display name lies about its identity. The approval policy
# must bind the actual registered class, never the #name output.
class Rackup::Handler::ApprovalSpecImpostor
  def self.name
    'Rackup::Handler::ApprovalSpecAllowed'
  end

  def self.run(app, **options)
    ApprovalSpecDoubles.calls << { handler: :impostor, app: app, options: options }
    nil
  end
end

describe Rackup::Approval do
  before do
    ApprovalSpecDoubles.reset!
    Rackup::Handler.register(:approval_spec_allowed, Rackup::Handler::ApprovalSpecAllowed)
    Rackup::Handler.register(:approval_spec_blocked, Rackup::Handler::ApprovalSpecBlocked)
    Rackup::Handler.register(:approval_spec_impostor, Rackup::Handler::ApprovalSpecImpostor)
    @dir = Dir.mktmpdir('rackup-approval-spec-')
  end

  after do
    FileUtils.remove_entry(@dir) if @dir && Dir.exist?(@dir)
  end

  def write_config(marker = 'config-version-v1')
    path = File.join(@dir, 'config.ru')
    File.write(path, <<~RUBY)
      run lambda { |_env| [200, { 'content-type' => 'text/plain' }, ['approval spec']] }
      # #{marker}
    RUBY
    path
  end

  def write_manifest(config_path, sha, handlers:, path_pinned: true, name: 'approval-table.json')
    manifest = {
      'configs' => [
        path_pinned ? { 'path' => config_path, 'sha256' => sha, 'version' => 'v1' }
                    : { 'sha256' => sha, 'version' => 'v1' }
      ],
      'handlers' => handlers
    }
    path = File.join(@dir, name)
    File.write(path, JSON.generate(manifest))
    path
  end

  it "coerces nil to a disabled policy and passes an Approval through unchanged" do
    Rackup::Approval.coerce(nil).must_be_nil
    policy = Rackup::Approval.new(handlers: ['cgi'])
    Rackup::Approval.coerce(policy).must_equal policy
  end

  it "builds a policy from a manifest hash and a JSON manifest file" do
    config = write_config
    sha = Rackup::Approval.fingerprint_file(config)
    manifest = write_manifest(config, sha, handlers: ['approval_spec_allowed'])

    manifest_hash = {
      'configs' => [{ 'path' => config, 'sha256' => sha }],
      'handlers' => ['approval_spec_allowed']
    }
    from_hash = Rackup::Approval.from_manifest(manifest_hash)
    from_hash.config_records.size.must_equal 1
    from_hash.handler_entries.must_equal ['approval_spec_allowed']

    from_file = Rackup::Approval.load_file(manifest)
    from_file.source_path.must_equal File.expand_path(manifest)
    from_file.verify_config!(config).version.must_equal 'v1'
  end

  it "verifies the final config bytes against the approved fingerprint before execution" do
    config = write_config('approved-marker-v1')
    sha_v1 = Rackup::Approval.fingerprint_file(config)
    policy = Rackup::Approval.new(configs: [{ path: config, sha256: sha_v1, version: 'v1' }])

    policy.verify_config!(config).version.must_equal 'v1'

    File.write(config, File.read(config).sub('approved-marker-v1', 'ordinary-deployment-v2'))
    sha_v2 = Rackup::Approval.fingerprint_file(config)

    error = proc { policy.verify_config!(config) }.must_raise(Rackup::Approval::Denied)
    error.stage.must_equal :config
    error.message.must_include sha_v2[0, 12]
    error.message.must_include sha_v1[0, 12]
  end

  it "binds a config record to its path when the manifest pins one" do
    approved = write_config('approved')
    other = File.join(@dir, 'other.ru')
    File.write(other, File.read(approved))
    sha = Rackup::Approval.fingerprint_file(approved)

    policy = Rackup::Approval.new(configs: [{ path: approved, sha256: sha }])
    policy.verify_config!(approved).must_be_kind_of Rackup::Approval::ConfigRecord

    # Same bytes, different final path: a path-pinned approval does not transfer.
    proc { policy.verify_config!(other) }.must_raise(Rackup::Approval::Denied)

    content_only = Rackup::Approval.new(configs: [{ sha256: sha }])
    content_only.verify_config!(other).must_be_kind_of Rackup::Approval::ConfigRecord
  end

  it "authorizes an explicit selector that is a registered approved handler key" do
    policy = Rackup::Approval.new(handlers: ['approval_spec_allowed'])
    policy.check_selector!('approval_spec_allowed', source: :explicit).must_equal true
    proc { policy.check_selector!('approval_spec_blocked', source: :explicit) }
      .must_raise(Rackup::Approval::Denied)
  end

  it "binds the resolved actual handler class to its registered key" do
    policy = Rackup::Approval.new(handlers: ['approval_spec_allowed'])
    handler = Rackup::Handler.get('approval_spec_allowed')
    Rackup::Handler.keys_for(handler).must_include :approval_spec_allowed
    policy.bind_handler!(handler, selector: 'approval_spec_allowed').must_equal true

    blocked = Rackup::Handler.get('approval_spec_blocked')
    error = proc { policy.bind_handler!(blocked) }.must_raise(Rackup::Approval::Denied)
    error.stage.must_equal :handler
  end

  it "does not accept a display name or a spoofed #name as handler permission" do
    policy = Rackup::Approval.new(handlers: ['Rackup::Handler::ApprovalSpecAllowed'])
    allowed = Rackup::Handler.get('approval_spec_allowed')
    policy.bind_handler!(allowed).must_equal true

    impostor = Rackup::Handler.get('approval_spec_impostor')
    impostor.name.must_equal 'Rackup::Handler::ApprovalSpecAllowed'
    proc { policy.bind_handler!(impostor) }.must_raise(Rackup::Approval::Denied)
  end

  it "reports gate events through an observer callback" do
    events = []
    config = write_config
    sha = Rackup::Approval.fingerprint_file(config)
    policy = Rackup::Approval.new(
      configs: [{ path: config, sha256: sha }],
      handlers: ['approval_spec_allowed'],
      observer: ->(event, details) { events << [event, details] }
    )

    policy.verify_config!(config)
    handler = Rackup::Handler.get('approval_spec_allowed')
    policy.check_selector!('approval_spec_allowed')
    policy.bind_handler!(handler)

    events.map(&:first).must_include :config_read
    events.map(&:first).must_include :config_allowed
    bound = events.find { |event, _| event == :handler_bound }
    bound[1][:approved].must_equal true
    bound[1][:registered_keys].must_include :approval_spec_allowed
  end

  it "parses the --approval CLI option" do
    options = Rackup::Server::Options.new.parse!(%w[--approval /etc/rackup/approval.json])
    options[:approval].must_equal '/etc/rackup/approval.json'

    inline = Rackup::Server::Options.new.parse!(%w[--approval=/tmp/table.json])
    inline[:approval].must_equal '/tmp/table.json'
  end

  describe "Rackup::Server startup path" do
    it "runs an explicitly selected approved handler after verifying the config" do
      config = write_config('server-v1')
      sha = Rackup::Approval.fingerprint_file(config)
      manifest = write_manifest(config, sha, handlers: ['approval_spec_allowed'])

      server = Rackup::Server.new(
        config: config,
        server: 'approval_spec_allowed',
        environment: 'none',
        approval: manifest
      )
      server.start

      calls = ApprovalSpecDoubles.calls
      calls.size.must_equal 1
      calls.first[:handler].must_equal :allowed
      calls.first[:app].must_be_kind_of Proc
    end

    it "stops before executing a replaced config whose version is not approved" do
      config = write_config('approved-v1')
      sha_v1 = Rackup::Approval.fingerprint_file(config)
      manifest = write_manifest(config, sha_v1, handlers: ['approval_spec_allowed'])

      File.write(config, File.read(config).sub('approved-v1', 'replaced-by-deployment-v2'))

      server = Rackup::Server.new(
        config: config,
        server: 'approval_spec_allowed',
        environment: 'none',
        approval: manifest
      )
      error = proc { server.start }.must_raise(Rackup::Approval::Denied)
      error.stage.must_equal :config
      ApprovalSpecDoubles.calls.must_be_empty
    end

    it "checks the default (environment) handler selection against the approval list" do
      config = write_config('default-v1')
      sha = Rackup::Approval.fingerprint_file(config)
      manifest = write_manifest(config, sha, handlers: ['approval_spec_allowed'])

      previous = ENV['RACKUP_HANDLER']
      ENV['RACKUP_HANDLER'] = 'approval_spec_blocked'
      begin
        server = Rackup::Server.new(config: config, environment: 'none', approval: manifest)
        error = proc { server.start }.must_raise(Rackup::Approval::Denied)
        error.stage.must_equal :handler
        error.message.must_include 'approval_spec_blocked'
        error.message.must_include 'default_env'
        ApprovalSpecDoubles.calls.must_be_empty
      ensure
        previous.nil? ? ENV.delete('RACKUP_HANDLER') : ENV['RACKUP_HANDLER'] = previous
      end
    end

    it "allows the default environment candidate when its registered key is approved" do
      config = write_config('default-approved-v1')
      sha = Rackup::Approval.fingerprint_file(config)
      manifest = write_manifest(config, sha, handlers: ['approval_spec_allowed'])

      previous = ENV['RACKUP_HANDLER']
      ENV['RACKUP_HANDLER'] = 'approval_spec_allowed'
      begin
        server = Rackup::Server.new(config: config, environment: 'none', approval: manifest)
        server.start

        calls = ApprovalSpecDoubles.calls
        calls.size.must_equal 1
        calls.first[:handler].must_equal :allowed
      ensure
        previous.nil? ? ENV.delete('RACKUP_HANDLER') : ENV['RACKUP_HANDLER'] = previous
      end
    end

    it "keeps the original behavior when no approval policy is supplied" do
      config = write_config('unmanaged-v1')
      server = Rackup::Server.new(
        config: config,
        server: 'approval_spec_blocked',
        environment: 'none'
      )
      server.start

      calls = ApprovalSpecDoubles.calls
      calls.size.must_equal 1
      calls.first[:handler].must_equal :blocked
    end

    it "accepts an Approval policy object directly as :approval" do
      config = write_config('object-policy-v1')
      policy = Rackup::Approval.for_config(config, handlers: ['approval_spec_allowed'], version: 'v1')

      server = Rackup::Server.new(
        config: config,
        server: 'approval_spec_allowed',
        environment: 'none',
        approval: policy
      )
      server.start
      ApprovalSpecDoubles.calls.size.must_equal 1
    end
  end
end
