# frozen_string_literal: true

# Self-contained spec for the pre-flight listen audit. It deliberately does
# not use the repo's test/helper.rb (which needs minitest-global_expectations);
# plain minitest ships as a default gem on every supported Ruby.
#
# Run:
#   ruby examples/listen_audit/spec_listen_audit.rb

require 'minitest/autorun'
require 'stringio'
require_relative 'listen_audit'

describe ListenAudit do
  before do
    @output = StringIO.new
    @runner = ListenAudit::Runner.new(output: @output)
    @runner.send(:register_handlers)
    ListenAudit::RecordingHandler.reset!
  end

  describe 'baseline pre-flight' do
    it 'reports development defaults of localhost:9292' do
      original = ENV.delete('RACK_ENV')
      defaults = Rackup::Server.new.default_options
      expect(defaults[:Host]).must_equal 'localhost'
      expect(defaults[:Port]).must_equal 9292
    ensure
      ENV['RACK_ENV'] = original if original
    end

    it 'flips the default host to 0.0.0.0 outside development' do
      original = ENV['RACK_ENV']
      ENV['RACK_ENV'] = 'production'
      defaults = Rackup::Server.new.default_options
      expect(defaults[:Host]).must_equal '0.0.0.0'
    ensure
      original.nil? ? ENV.delete('RACK_ENV') : ENV['RACK_ENV'] = original
    end

    it 'parses CLI -o/-p into string-valued :Host/:Port' do
      parsed = Rackup::Server::Options.new.parse!(%w[-o 10.0.0.8 -p 4100])
      expect(parsed[:Host]).must_equal '10.0.0.8'
      expect(parsed[:Port]).must_equal '4100'
    end

    it 'rejects legacy config.ru magic comments on Rack 3' do
      Dir.mktmpdir do |dir|
        path = File.join(dir, 'legacy.ru')
        File.write(path, "#\\ -p 4567\nrun ->(e) { [200, {}, []] }\n")
        error = expect { Rack::Builder.parse_file(path) }.must_raise(RuntimeError)
        expect(error.message).must_match(/no longer supported/)
      end
    end
  end

  describe 'recording handler' do
    it 'captures the exact Host/Port Server#start delivers via ARGV' do
      argv = ['-s', 'recording', '-o', '10.0.0.8', '-p', '4100',
              '-b', 'run ->(e){[200,{},[]]}']
      call = start_guarded(argv)
      expect(call.host).must_equal '10.0.0.8'
      expect(call.port).must_equal '4100'
    end

    it 'falls back to default Host/Port when no CLI override is given' do
      argv = ['-s', 'recording', '-b', 'run ->(e){[200,{},[]]}']
      call = start_guarded(argv)
      expect(call.host).must_equal 'localhost'
      expect(call.port).must_equal 9292
    end

    it 'accepts programmatic option hashes without merging defaults' do
      call = ListenAudit::Guard.without_binding do
        Rackup::Server.new(
          server: :recording,
          app: ->(e) { [200, {}, []] },
          Host: '192.168.10.20',
          Port: 8443
        ).start
      end
      expect(call.host).must_equal '192.168.10.20'
      expect(call.port).must_equal 8443
    end

    it 're-selects BindAddress and applies the WEBrick-style port fallback' do
      call = ListenAudit::RecordingHandler.run(Object.new, Host: '10.0.0.8', Port: '4100')
      expect(call.reselected[:BindAddress]).must_equal '10.0.0.8'
      expect(call.reselected[:Port]).must_equal '4100'

      fallback = ListenAudit::RecordingHandler.run(Object.new, Host: nil, Port: nil)
      expect(fallback.reselected[:Port]).must_equal 8080
    end
  end

  describe 'binding guard' do
    it 'blocks TCPServer construction inside the block' do
      ListenAudit::Guard.without_binding do
        expect { TCPServer.new('127.0.0.1', 0) }
          .must_raise(ListenAudit::SocketForbidden)
      end
    end

    it 'restores the original socket methods afterwards' do
      original = TCPServer.instance_method(:initialize)
      ListenAudit::Guard.without_binding { :noop }
      restored = TCPServer.instance_method(:initialize)
      expect(restored).must_equal original
    end
  end

  describe 'approval registry' do
    it 'treats an unchanged address as covered and a changed one as stale' do
      approvals = [ListenAudit::Approval.new(host: 'localhost', port: 9292,
                                             note: 'first-run')]
      expect(approvals.first.covers?('localhost', 9292)).must_equal true
      expect(approvals.first.covers?('10.0.0.8', 4100)).must_equal false
    end
  end

  describe 'full report' do
    it 'renders both sections with zero socket creation' do
      @runner.run
      text = @output.string
      expect(text).must_include 'BASELINE PRE-FLIGHT'
      expect(text).must_include 'LIVE DRY RUNS'
      expect(text).must_include '10.0.0.8:4100'
      expect(text).must_include 'stale'
      expect(text).must_include 'sockets opened: 0'
      expect(ListenAudit::RecordingHandler.calls.length).must_be :>=, 5
    end
  end

  private

  def start_guarded(argv)
    original_argv = ARGV.dup
    original_env = ENV.to_h
    ARGV.replace(argv)
    ListenAudit::Guard.without_binding { Rackup::Server.new.start }
    ListenAudit::RecordingHandler.last
  ensure
    ARGV.replace(original_argv)
    ENV.replace(original_env)
  end
end
