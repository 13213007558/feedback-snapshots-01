# frozen_string_literal: true

require 'json'
require 'rbconfig'

module ForensicsCommon
  REPLAY_DIR = File.expand_path(__dir__)
  PACKAGE_ROOT = File.expand_path('..', REPLAY_DIR)
  WORKSPACE_ROOT = File.expand_path('../..', REPLAY_DIR)

  FIXTURES_DIR = File.join(PACKAGE_ROOT, 'fixtures')
  RESULTS_DIR = File.join(PACKAGE_ROOT, 'results')
  PROBE_FIXTURES_DIR = File.join(RESULTS_DIR, 'probe-fixtures')

  VENDOR_RACK_LIB = File.join(PACKAGE_ROOT, 'vendor', 'rack-3.2.8', 'lib')
  VENDOR_WEBRICK_LIB = File.join(PACKAGE_ROOT, 'vendor', 'webrick-1.9.1')

  module_function

  # Prefer the vendored, hashed copies so the replay is offline and stable;
  # the workspace rackup handler sources are loaded from WORKSPACE_ROOT/lib.
  def setup_load_path
    $LOAD_PATH.unshift(VENDOR_RACK_LIB)
    $LOAD_PATH.unshift(VENDOR_WEBRICK_LIB)
    $LOAD_PATH.unshift(File.join(WORKSPACE_ROOT, 'lib'))
    nil
  end

  def replay_at
    ENV['FORENSIC_REPLAY_AT'] || '2026-12-05T00:00:00+08:00'
  end

  def write_json(path, object)
    FileUtils.mkdir_p(File.dirname(path)) rescue nil
    File.binwrite(path, JSON.pretty_generate(object) + "\n")
  end

  def read_json(path)
    JSON.parse(File.binread(path))
  end

  def git_rev
    path = File.join(WORKSPACE_ROOT, '.git')
    return nil unless File.exist?(path)
    out = `git -C "#{WORKSPACE_ROOT}" rev-parse HEAD 2>/dev/null`.strip
    out.empty? ? nil : out
  end

  def runtime_info
    setup_load_path
    require 'rack'
    require 'webrick'

    {
      generated_at: replay_at,
      ruby: {
        version: RUBY_VERSION,
        platform: RUBY_PLATFORM,
        engine: defined?(RUBY_ENGINE) ? RUBY_ENGINE : 'ruby',
        executable: RbConfig.ruby
      },
      rack: {
        version: Rack::VERSION,
        loaded_from: $LOADED_FEATURES.grep(%r{rack/version\.rb\z}).first
      },
      webrick: {
        version: WEBrick::VERSION,
        loaded_from: $LOADED_FEATURES.grep(%r{webrick/version\.rb\z}).first
      },
      rackup_under_test: {
        root: WORKSPACE_ROOT,
        git_rev: git_rev,
        cgi_handler: File.join(WORKSPACE_ROOT, 'lib/rackup/handler/cgi.rb'),
        webrick_handler: File.join(WORKSPACE_ROOT, 'lib/rackup/handler/webrick.rb')
      },
      replay_constraints: [
        'Local TCP bind(2) was denied by the sandbox (Errno::EPERM); WEBrick cases construct a real Server with DoNotListen=true and drive the real HTTP parser and Rackup::Handler::WEBrick#service with a StringIO.',
        'Outbound gem fetch was blocked by the filtering proxy (rubygems.org CONNECT 403; index.rubygems.org denied); Rack 3.2.8 and WEBrick 1.9.1 sources are vendored under forensics/vendor and hashed in MANIFEST.sha256.'
      ]
    }
  end
end
