# frozen_string_literal: true

# Acceptance verification for Net::SCP::Scope.
#
# This script exercises the real Net::SCP state machines (lib/net/scp.rb,
# upload.rb, download.rb) against an in-process, network-free channel double
# and a stateful fake SCP peer. Fixtures are real two-level temporary
# directory trees; nothing opens a socket.
#
#   sh .feedback/ruby-env.sh ruby -Ilib test/scope_acceptance.rb
#
# It runs one scoped upload (recursive tree with same-named leaves plus a
# caller-opened IO sharing the approved display name) and one scoped download
# (same shape), then reconciles the members the channel really handled, the
# transferred contents and the rejected items, and checks the lifecycle of
# caller-owned IO after both success and failure.

$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))

require 'net/scp'
require 'net/ssh/buffer'
require 'fileutils'
require 'tmpdir'
require 'logger'
require 'stringio'

module ScopeAcceptance
  module Checks
    def check(report, label, condition, detail = nil)
      report.add(label, condition, detail)
      condition
    end
  end

  class Report
    attr_reader :entries

    def initialize
      @entries = []
      @section = nil
    end

    def section(title)
      @section = title
      puts
      puts "== #{title} =="
    end

    def add(label, ok, detail = nil)
      @entries << { :section => @section, :label => label, :ok => !!ok, :detail => detail }
      mark = ok ? 'PASS' : 'FAIL'
      puts "  [#{mark}] #{label}#{" -- #{detail}" if detail && !ok}"
    end

    def passed?
      @entries.all? { |entry| entry[:ok] }
    end

    def counts
      [@entries.count { |e| e[:ok] }, @entries.count { |e| !e[:ok] }]
    end

    def print_summary
      passed, failed = counts
      puts
      puts '------------------------------------------------------------'
      puts "Scope acceptance: #{passed} passed, #{failed} failed"
      puts '------------------------------------------------------------'
    end
  end

  # Minimal Net::SSH session stand-in: only #logger and #open_channel are used
  # by Net::SCP#initialize and #start_command.
  class FakeSession
    attr_reader :logger, :channels

    def initialize
      @log_io = StringIO.new
      @logger = Logger.new(@log_io)
      @logger.level = Logger::WARN
      @channels = []
    end

    def log_text
      @log_io.string
    end

    def open_channel
      channel = FakeChannel.new(self)
      @channels << channel
      yield channel
      channel
    end
  end

  # Channel double implementing the small surface Net::SCP uses:
  # property storage ([]/[]=), exec with immediate success callback, the
  # on_close/on_data/on_process/on_request registrations, send_data, eof! and
  # close. Outbound SCP bytes are retained for the peer and for assertions.
  class FakeChannel
    attr_reader :props, :sent_events, :inbound, :exec_command,
                :exit_status, :process_error, :close_error

    def initialize(_session)
      @props = {}
      @sent_events = []
      @outbound = +''
      @outbound_pos = 0
      @inbound = +''
      @callbacks = {}
      @requests = {}
      @exit_status = nil
      @closing = false
      @close_fired = false
      @eof = false
      @process_error = nil
      @close_error = nil
      @peer = nil
    end

    def [](key)
      @props[key]
    end

    def []=(key, value)
      @props[key] = value
    end

    def exec(command, &block)
      @exec_command = command
      block.call(self, true)
    end

    def on_close(&block)
      @callbacks[:close] = block
    end

    def on_data(&block)
      @callbacks[:data] = block
    end

    def on_extended_data(&_block)
      # extended data is only logged by Net::SCP; nothing to simulate
    end

    def on_process(&block)
      @callbacks[:process] = block
    end

    def on_request(type, &block)
      @requests[type] = block
    end

    def send_data(data)
      bytes = data.to_s.b
      @sent_events << bytes
      @outbound << bytes
      bytes.bytesize
    end

    def eof!
      @eof = true
    end

    def eof?
      @eof
    end

    def closing?
      @closing
    end

    def close
      @closing = true
    end

    def outbound_new
      data = @outbound[@outbound_pos..] || +''
      @outbound_pos += data.bytesize
      data
    end

    def outbound_size
      @outbound.bytesize
    end

    def queue_inbound(data)
      @inbound << data.to_s.b
    end

    def deliver_inbound!
      return if @inbound.empty?

      data = @inbound
      @inbound = +''
      @callbacks[:data]&.call(self, data)
    end

    def run_process!
      @callbacks[:process].call(self)
    rescue StandardError => error
      @process_error = error
      raise
    end

    def signal_exit!(status)
      @exit_status = status
      buffer = Net::SSH::Buffer.new
      buffer.write_long(status)
      @requests['exit-status']&.call(self, buffer)
    end

    def fire_close!
      return if @close_fired

      @close_fired = true
      @closing = true
      @callbacks[:close]&.call(self)
    rescue StandardError => error
      @close_error = error
      raise
    end
  end

  # Fake remote `scp -t` receiver for uploads. Parses the client SCP stream,
  # answers directives with NULs and materializes received members under a
  # real on-disk "remote" root, so contents are cross-checkable from disk.
  class UploadPeer
    attr_reader :members, :failed, :exit_status, :received

    def initialize(remote_root, fail_after: nil)
      @remote_root = remote_root
      @fail_after = fail_after
      FileUtils.mkdir_p(@remote_root)
      @parse = +''
      @replies = +''
      @dir_stack = []
      @file = nil
      @members = []
      @received = {}
      @initial_sent = false
      @root_e_seen = false
      @failed = false
      @exit_status = 0
      @channel = nil
    end

    def attach(channel)
      @channel = channel
    end

    def failed?
      @failed
    end

    def done?
      return true if @root_e_seen
      # A top-level file/IO transfer has no E directive: once its marker was
      # finalized (@file cleared) and the client reached its own finish/eof,
      # the peer side of the exchange is complete.
      return true if @channel && @channel.eof? && @file.nil? && @dir_stack.empty?

      false
    end

    def step
      @channel.queue_inbound("\0") unless @initial_sent

      @initial_sent = true
      @parse << @channel.outbound_new
      parse!
      unless @replies.empty?
        @channel.queue_inbound(@replies)
        @replies = +''
      end
    end

    private

    def parse!
      loop do
        if @file
          if @file[:phase] == :data
            return unless @parse.bytesize > 0

            consume_file_data
            next
          elsif @file[:phase] == :marker
            return unless @parse.bytesize > 0

            consume_file_marker
            next
          end
        end

        newline = @parse.index("\n")
        return unless newline

        line = @parse[0...newline]
        @parse = @parse[(newline + 1)..]
        handle_line(line)
      end
    end

    def consume_file_data
      file = @file
      take = [file[:remaining], @parse.bytesize].min
      data = @parse.byteslice(0, take)
      @parse = @parse[data.bytesize..]
      file[:io].write(data)
      file[:remaining] -= data.bytesize

      return unless file[:remaining] <= 0

      file[:io].close
      @received[file[:rel_path]] = File.binread(file[:fs_path])
      file[:phase] = :marker
    end

    def consume_file_marker
      file = @file
      marker = @parse.byteslice(0, 1)
      @parse = @parse[1..] if marker == "\0"

      @members << { :kind => :file, :name => file[:name], :path => file[:rel_path], :size => file[:size] }
      @file = nil

      if @fail_after == :file_complete
        @failed = true
        @exit_status = 1
        return
      end

      @replies << "\0"
    end

    def handle_line(line)
      case line[0]
      when 'T'
        @members << { :kind => :times, :line => line }
        @replies << "\0"
      when 'D'
        _mode, _size, name = line[1..].split(' ', 3)
        rel_path = File.join(*@dir_stack, name)
        FileUtils.mkdir_p(File.join(@remote_root, rel_path))
        @dir_stack << name
        @members << { :kind => :directory, :name => name, :path => rel_path }
        @replies << "\0"
      when 'C'
        mode_text, size_text, name = line[1..].split(' ', 3)
        size = size_text.to_i
        rel_path = File.join(*@dir_stack, name)
        fs_path = File.join(@remote_root, rel_path)
        FileUtils.mkdir_p(File.dirname(fs_path))
        io = File.open(fs_path, 'wb')
        @file = { :io => io, :fs_path => fs_path, :rel_path => rel_path,
                  :name => name, :size => size, :remaining => size, :phase => :data }
        @members << { :kind => :file_directive, :name => name, :path => rel_path, :size => size,
                      :mode => mode_text.to_i(8) }
        @replies << "\0"
      when 'E'
        name = @dir_stack.pop
        @members << { :kind => :end, :name => name }
        @root_e_seen = true if @dir_stack.empty?
        @replies << "\0"
      else
        @members << { :kind => :unknown, :line => line }
      end
    end
  end

  # Fake remote `scp -f` sender for downloads. Runs an explicit script of D/C/E
  # directives and file payloads, pacing each exchange on the client's NUL ACKs.
  class DownloadPeer
    attr_reader :failed, :exit_status, :events, :acks

    def initialize(script, fail_partial: nil)
      @script = script
      @fail_partial = fail_partial
      @index = 0
      @acks = 0
      @baseline = 0
      @phase = :start
      @replies = +''
      @done = false
      @failed = false
      @exit_status = 0
      @events = []
      @current_file = nil
      @channel = nil
    end

    def attach(channel)
      @channel = channel
    end

    def failed?
      @failed
    end

    def done?
      @done
    end

    def step
      consume_client_acks
      advance
      unless @replies.empty?
        @channel.queue_inbound(@replies)
        @replies = +''
      end
    end

    private

    def consume_client_acks
      data = @channel.outbound_new
      data.each_byte { |byte| @acks += 1 if byte == 0 }
    end

    def advance
      loop do
        case @phase
        when :start
          return unless @acks >= 1

          @baseline = @acks
          @phase = :next_op
        when :next_op
          if @index >= @script.size
            @phase = :done
            @done = true
            return
          end

          op = @script[@index]
          @index += 1
          if op[0] == :line
            @replies << op[1]
            @events << { :kind => :line, :data => op[1] }
            @phase = :await_ack
          elsif op[0] == :file
            _tag, name, mode, content = op
            directive = "C%04o %d %s\n" % [mode, content.bytesize, name]
            @replies << directive
            @current_file = { :name => name, :content => content }
            @events << { :kind => :directive, :line => directive }
            @phase = :await_c_ack
          end
        when :await_ack
          return unless @acks > @baseline

          @baseline = @acks
          @phase = :next_op
        when :await_c_ack
          return unless @acks > @baseline

          @baseline = @acks
          file = @current_file
          if @fail_partial
            partial = file[:content].byteslice(0, @fail_partial)
            @replies << partial
            @events << { :kind => :data, :bytes => partial.bytesize, :partial => true }
            @failed = true
            @exit_status = 1
            @phase = :failed
            return
          end

          @replies << file[:content]
          @replies << "\0"
          @events << { :kind => :data, :bytes => file[:content].bytesize, :marker => true }
          @phase = :await_file_ack
        when :await_file_ack
          return unless @acks > @baseline

          @baseline = @acks
          @phase = :next_op
        when :failed, :done
          return
        end
      end
    end
  end

  # Drives the real Net::SCP state machines against the channel/peer doubles
  # and runs the full upload/download reconciliation scenario.
  class Runner
    include Checks

    def drive_channel(channel, peer, max_steps = 100_000)
    peer.attach(channel)
    steps = 0
    loop do
      steps += 1
      raise "pump did not settle after #{max_steps} steps" if steps > max_steps

      peer.step
      channel.deliver_inbound!

      process_error = nil
      begin
        channel.run_process!
      rescue StandardError => error
        process_error = error
      end

      if process_error
        channel.fire_close! rescue nil
        return channel
      end

      if peer.failed?
        channel.signal_exit!(peer.exit_status || 1) if channel.exit_status.nil?
        channel.fire_close! rescue nil
        return channel
      end

      if channel[:state] == :finish && channel.eof? && peer.done?
        channel.signal_exit!(0) if channel.exit_status.nil?
        channel.fire_close! rescue nil
        return channel
      end
    end
  end

  def perform_upload(scp, local, remote, options, peer)
    channel = scp.upload(local, remote, options)
    drive_channel(channel, peer)
    { :channel => channel, :peer => peer }
  end

  def perform_download(scp, remote, local, options, peer)
    channel = scp.download(remote, local, options)
    drive_channel(channel, peer)
    { :channel => channel, :peer => peer }
  end

  def decision_summary(channel)
    (channel[:scope_decisions] || []).map do |decision|
      entry = decision.entry
      {
        :allowed => decision.allowed?,
        :reason => decision.reason,
        :direction => entry.direction,
        :kind => entry.kind,
        :name => entry.name,
        :source => entry.source.is_a?(String) ? entry.source : "<IO #{entry.source.class}#{' path=' + entry.source.path.inspect if entry.source.respond_to?(:path) && entry.source.path}>" ,
        :target => entry.target.is_a?(String) ? entry.target : "<IO #{entry.target.class}#{' path=' + entry.target.path.inspect if entry.target.respond_to?(:path) && entry.target.path}>"
      }
    end
  end

  def run
    report = Report.new

    Dir.mktmpdir('net-scp-scope-accept-') do |tmp|
      root = File.realpath(tmp)
      build_fixtures(root)
      scp = Net::SCP.new(FakeSession.new)
      approval = Net::SCP::Scope.new

      run_upload_recursive(report, root, scp, approval)
      run_upload_registered_io(report, root, scp, approval)
      run_upload_denied_io(report, root, scp, approval)
      run_upload_failure_lifecycle(report, root, scp, approval)
      run_download_recursive(report, root, scp, approval)
      run_download_registered_io(report, root, scp, approval)

      report.section('Cross-ledger reconciliation')
      check(report, 'one shared scope ledger recorded every phase',
            approval.decisions.size >= 12, "decisions=#{approval.decisions.size}")
      shared_names = approval.decisions.map { |d| d.entry.name }.group_by { |name| name }
      check(report, 'display name same.txt was evaluated for multiple real members',
            (shared_names['same.txt'] || []).size >= 5,
            "same.txt decisions=#{(shared_names['same.txt'] || []).size}")
    end

    report.print_summary
    report
  end

  private

  CONTENTS = {
    :up_alpha_same => "UPLOAD-ALPHA-same.txt approved payload\n",
    :up_alpha_keep => 'upload alpha keep.txt contents',
    :up_beta_same  => "UPLOAD-BETA-same.txt rejected payload\n",
    :up_beta_drop  => 'upload beta drop.txt contents',
    :up_decoy_same => "UPLOAD-DECOY-IO registered same-display-name payload\n",
    :up_late_same  => "UPLOAD-LATE-IO unregistered same-display-name payload\n",
    :up_fail       => 'UPLOAD-FAILURE caller IO read fully before missing ack',
    :dn_alpha_same => "DOWNLOAD-ALPHA-same.txt approved payload\n",
    :dn_alpha_notes => 'download alpha notes.txt contents',
    :dn_beta_same  => "DOWNLOAD-BETA-same.txt rejected payload\n",
    :dn_beta_secret => 'download beta secret.txt contents',
    :dn_io_ok      => "DOWNLOAD-IO registered caller sink same-display-name payload\n",
    :dn_io_late    => 'DOWNLOAD-IO unregistered sink bytes must be discarded',
    :dn_fail       => 'DOWNLOAD-FAIL partial payload 0123456789ABCDEF'
  }.freeze

  def build_fixtures(root)
    up_src = File.join(root, 'up', 'src')
    dn_src = File.join(root, 'dn', 'src')

    FileUtils.mkdir_p("#{up_src}/archive/alpha")
    FileUtils.mkdir_p("#{up_src}/archive/beta")
    FileUtils.mkdir_p("#{up_src}/decoy")
    FileUtils.mkdir_p("#{up_src}/late")
    FileUtils.mkdir_p("#{up_src}/fail")
    File.binwrite("#{up_src}/archive/alpha/same.txt", CONTENTS[:up_alpha_same])
    File.binwrite("#{up_src}/archive/alpha/keep.txt", CONTENTS[:up_alpha_keep])
    File.binwrite("#{up_src}/archive/beta/same.txt", CONTENTS[:up_beta_same])
    File.binwrite("#{up_src}/archive/beta/drop.txt", CONTENTS[:up_beta_drop])
    File.binwrite("#{up_src}/decoy/same.txt", CONTENTS[:up_decoy_same])
    File.binwrite("#{up_src}/late/same.txt", CONTENTS[:up_late_same])
    File.binwrite("#{up_src}/fail/same.txt", CONTENTS[:up_fail])

    FileUtils.mkdir_p("#{dn_src}/archive/alpha")
    FileUtils.mkdir_p("#{dn_src}/archive/beta")
    FileUtils.mkdir_p("#{dn_src}/one")
    FileUtils.mkdir_p(File.join(root, 'dn', 'dst'))
    File.binwrite("#{dn_src}/archive/alpha/same.txt", CONTENTS[:dn_alpha_same])
    File.binwrite("#{dn_src}/archive/alpha/notes.txt", CONTENTS[:dn_alpha_notes])
    File.binwrite("#{dn_src}/archive/beta/same.txt", CONTENTS[:dn_beta_same])
    File.binwrite("#{dn_src}/archive/beta/secret.txt", CONTENTS[:dn_beta_secret])
    File.binwrite("#{dn_src}/one/same.txt", CONTENTS[:dn_io_ok])
  end

  def run_upload_recursive(report, root, scp, approval)
    report.section('Upload 1/4: recursive two-subtree archive, scope = alpha subtree only')

    up_src = File.join(root, 'up', 'src')
    remote_root = File.join(root, 'up', 'remote-a')
    approval.register(File.expand_path("#{up_src}/archive/alpha"),
                      '/virtual/up/incoming/archive/alpha', direction: :upload)

    peer = UploadPeer.new(remote_root)
    result = perform_upload(scp, "#{up_src}/archive", '/virtual/up/incoming',
                           { :recursive => true, :scope => approval }, peer)
    channel = result[:channel]

    check(report, 'recursive upload completed without a state-machine error',
          channel.process_error.nil? && channel.close_error.nil?,
          [channel.process_error, channel.close_error].compact.map(&:message).join(' | '))

    dirs = peer.members.select { |m| m[:kind] == :directory }.map { |m| m[:path] }
    files = peer.members.select { |m| m[:kind] == :file_directive }.map { |m| m[:path] }
    ends = peer.members.select { |m| m[:kind] == :end }.map { |m| m[:name] }

    check(report, 'channel announced root D archive and D alpha',
          dirs.include?('archive') && dirs.include?(File.join('archive', 'alpha')), dirs.inspect)
    check(report, 'channel never announced D beta (rejected subtree)',
          dirs.none? { |path| path.include?('beta') }, dirs.inspect)
    check(report, 'channel sent alpha/same.txt and alpha/keep.txt',
          files.include?(File.join('archive', 'alpha', 'same.txt')) &&
            files.include?(File.join('archive', 'alpha', 'keep.txt')), files.inspect)
    check(report, 'channel never sent beta/same.txt or beta/drop.txt',
          files.none? { |path| path.include?('beta') }, files.inspect)
    check(report, 'channel closed both directory levels with E',
          ends.count('alpha') == 1 && ends.count('archive') == 1, ends.inspect)

    check(report, 'peer disk received alpha/same.txt with exact content',
          File.binread("#{remote_root}/archive/alpha/same.txt") == CONTENTS[:up_alpha_same])
    check(report, 'peer disk received alpha/keep.txt with exact content',
          File.binread("#{remote_root}/archive/alpha/keep.txt") == CONTENTS[:up_alpha_keep])
    check(report, 'peer disk has no beta subtree',
          !File.exist?("#{remote_root}/archive/beta"))

    raw_stream = channel.sent_events.join
    check(report, 'channel byte stream contains the approved alpha payload',
          raw_stream.include?(CONTENTS[:up_alpha_same]))
    check(report, 'channel byte stream never contains the beta payload',
          !raw_stream.include?(CONTENTS[:up_beta_same]) && !raw_stream.include?(CONTENTS[:up_beta_drop]))

    decisions = decision_summary(channel)
    allowed = decisions.select { |d| d[:allowed] }
    rejected = decisions.reject { |d| d[:allowed] }
    check(report, 'ledger allowed exactly alpha D and its two files',
          allowed.map { |d| d[:name] }.sort == %w[keep.txt same.txt alpha].sort,
          allowed.map { |d| "#{d[:kind]}:#{d[:name]}" }.inspect)
    beta_same = rejected.find { |d| d[:name] == 'same.txt' }
    check(report, 'rejected same.txt is the BETA real source, not alpha',
          beta_same && beta_same[:source].end_with?('/up/src/archive/beta/same.txt') &&
            beta_same[:target] == '/virtual/up/incoming/archive/beta/same.txt',
          beta_same.inspect)
    check(report, 'ledger recorded beta D plus beta/same.txt and beta/drop.txt as rejected',
          rejected.size == 3 && rejected.any? { |d| d[:kind] == :directory && d[:name] == 'beta' } &&
            rejected.any? { |d| d[:name] == 'drop.txt' },
          rejected.map { |d| "#{d[:kind]}:#{d[:source]}" }.inspect)
    check(report, 'the two same.txt members share a display name but have distinct real pairs',
          decisions.count { |d| d[:name] == 'same.txt' } == 2 &&
            decisions.select { |d| d[:name] == 'same.txt' }.map { |d| d[:source] }.uniq.size == 2)
  end

  def run_upload_registered_io(report, root, scp, approval)
    report.section('Upload 2/4: caller-opened File IO with the same display name, registered')

    io_path = File.join(root, 'up', 'src', 'decoy', 'same.txt')
    caller_io = File.open(io_path, 'rb')
    approval.register(caller_io, '/virtual/up/io-drop/same.txt', direction: :upload)

    peer = UploadPeer.new(File.join(root, 'up', 'remote-b'))
    result = perform_upload(scp, caller_io, '/virtual/up/io-drop/same.txt',
                           { :scope => approval }, peer)
    channel = result[:channel]

    check(report, 'registered IO upload completed without error',
          channel.process_error.nil? && channel.close_error.nil?,
          [channel.process_error, channel.close_error].compact.map(&:message).join(' | '))
    directive = peer.members.find { |m| m[:kind] == :file_directive }
    check(report, 'IO item was announced with display name same.txt',
          directive && directive[:name] == 'same.txt' && directive[:size] == CONTENTS[:up_decoy_same].bytesize,
          directive.inspect)
    check(report, 'peer received the IO bytes under the registered target',
          File.binread(File.join(root, 'up', 'remote-b', 'same.txt')) == CONTENTS[:up_decoy_same])
    check(report, "caller's original IO is still open after success (library never closes caller IO)",
          !caller_io.closed?)
    caller_io.rewind
    check(report, "caller's IO remains readable with its original content",
          caller_io.read == CONTENTS[:up_decoy_same])
    caller_io.close

    decisions = decision_summary(channel)
    check(report, 'ledger has one allowed IO decision bound to the caller object and real path',
          decisions.size == 1 && decisions.first[:allowed] && decisions.first[:name] == 'same.txt' &&
            decisions.first[:source].include?('File') && decisions.first[:source].include?('decoy/same.txt'),
          decisions.inspect)
  end

  def run_upload_denied_io(report, root, scp, approval)
    report.section('Upload 3/4: unregistered caller IO reusing the approved target/display name')

    io_path = File.join(root, 'up', 'src', 'late', 'same.txt')
    caller_io = File.open(io_path, 'rb')
    peer = UploadPeer.new(File.join(root, 'up', 'remote-c'))
    result = perform_upload(scp, caller_io, '/virtual/up/io-drop/same.txt',
                           { :scope => approval }, peer)
    channel = result[:channel]

    check(report, 'denied IO transfer finishes cleanly in non-strict mode (report, not abort)',
          channel.process_error.nil? && channel.close_error.nil?,
          [channel.process_error, channel.close_error].compact.map(&:message).join(' | '))
    check(report, 'channel sent no SCP directive or data for the denied IO',
          channel.sent_events.empty?, channel.sent_events.map(&:inspect).first.to_s)
    check(report, 'peer wrote no file for the denied IO',
          !File.exist?(File.join(root, 'up', 'remote-c', 'same.txt')))
    decisions = decision_summary(channel)
    denied = decisions.first
    check(report, 'ledger rejected the IO by its real source even though target and display match the approved IO',
          decisions.size == 1 && denied && !denied[:allowed] && denied[:name] == 'same.txt' &&
            denied[:target] == '/virtual/up/io-drop/same.txt' &&
            denied[:source].include?('late/same.txt'),
          denied.inspect)
    check(report, "denied caller IO is left open for the caller to dispose",
          !caller_io.closed?)
    caller_io.close
  end

  def run_upload_failure_lifecycle(report, root, scp, approval)
    report.section('Upload 4/4: channel fails after data; caller IO disposition')

    io_path = File.join(root, 'up', 'src', 'fail', 'same.txt')
    caller_io = File.open(io_path, 'rb')
    approval.register(caller_io, '/virtual/up/fail/same.txt', direction: :upload)

    peer = UploadPeer.new(File.join(root, 'up', 'remote-d'), :fail_after => :file_complete)
    result = perform_upload(scp, caller_io, '/virtual/up/fail/same.txt',
                           { :scope => approval }, peer)
    channel = result[:channel]

    check(report, 'failure surfaces as Net::SCP::Error with exit status 1',
          channel.close_error.is_a?(Net::SCP::Error) &&
            /SCP did not finish successfully \(1\)/.match?(channel.close_error.message),
          channel.close_error.class.name + ': ' + channel.close_error.message.to_s)
    check(report, 'peer had already received the full payload before the missing final ack',
          File.binread(File.join(root, 'up', 'remote-d', 'same.txt')) == CONTENTS[:up_fail])
    check(report, "caller's original IO is NOT closed by the library after failure",
          !caller_io.closed?)
    caller_io.rewind
    check(report, "caller's original IO is still usable and intact after failure",
          caller_io.read == CONTENTS[:up_fail])
    caller_io.close
  end

  def run_download_recursive(report, root, scp, approval)
    report.section('Download 1/2: scripted two-subtree tree, scope = alpha subtree only')

    dn_dst = File.join(root, 'dn', 'dst')
    approval.register('/virtual/dn/out/archive/alpha',
                      File.expand_path(File.join(dn_dst, 'archive', 'alpha')), direction: :download)

    script = [
      [:line, "D0755 0 archive\n"],
      [:line, "D0755 0 alpha\n"],
      [:file, 'same.txt', 0o644, CONTENTS[:dn_alpha_same]],
      [:file, 'notes.txt', 0o644, CONTENTS[:dn_alpha_notes]],
      [:line, "E\n"],
      [:line, "D0755 0 beta\n"],
      [:file, 'same.txt', 0o644, CONTENTS[:dn_beta_same]],
      [:file, 'secret.txt', 0o644, CONTENTS[:dn_beta_secret]],
      [:line, "E\n"],
      [:line, "E\n"]
    ]
    peer = DownloadPeer.new(script)
    result = perform_download(scp, '/virtual/dn/out/archive', dn_dst,
                              { :recursive => true, :scope => approval }, peer)
    channel = result[:channel]

    check(report, 'recursive download completed without a state-machine error',
          channel.process_error.nil? && channel.close_error.nil?,
          [channel.process_error, channel.close_error].compact.map(&:message).join(' | '))
    check(report, 'alpha/same.txt landed with exact approved content',
          File.binread("#{dn_dst}/archive/alpha/same.txt") == CONTENTS[:dn_alpha_same])
    check(report, 'alpha/notes.txt landed with exact content',
          File.binread("#{dn_dst}/archive/alpha/notes.txt") == CONTENTS[:dn_alpha_notes])
    check(report, 'approved alpha directory exists', File.directory?("#{dn_dst}/archive/alpha"))
    check(report, 'top request anchor archive directory was created',
          File.directory?("#{dn_dst}/archive"))
    check(report, 'rejected beta directory was never created',
          !File.exist?("#{dn_dst}/archive/beta"))
    check(report, 'rejected beta files are absent from disk',
          !File.exist?("#{dn_dst}/archive/beta/same.txt") &&
            !File.exist?("#{dn_dst}/archive/beta/secret.txt"))
    check(report, 'exactly the rejected beta bytes were drained and discarded',
          channel[:discarded_bytes] == CONTENTS[:dn_beta_same].bytesize + CONTENTS[:dn_beta_secret].bytesize,
          "discarded=#{channel[:discarded_bytes]}")

    decisions = decision_summary(channel)
    allowed = decisions.select { |d| d[:allowed] }
    rejected = decisions.reject { |d| d[:allowed] }
    check(report, 'ledger allowed alpha D and its two files by real remote/local pairs',
          allowed.map { |d| d[:name] }.sort == %w[notes.txt same.txt alpha].sort,
          allowed.map { |d| "#{d[:kind]}:#{d[:source]} -> #{d[:target]}" }.inspect)
    beta_same = rejected.find { |d| d[:name] == 'same.txt' }
    check(report, 'rejected download same.txt binds the beta remote source and beta local target',
          beta_same && beta_same[:source] == '/virtual/dn/out/archive/beta/same.txt' &&
            beta_same[:target].end_with?('/dn/dst/archive/beta/same.txt'),
          beta_same.inspect)
    check(report, 'ledger rejected beta D, beta/same.txt and beta/secret.txt',
          rejected.size == 3 && rejected.any? { |d| d[:kind] == :directory && d[:name] == 'beta' } &&
            rejected.any? { |d| d[:name] == 'secret.txt' },
          rejected.map { |d| "#{d[:kind]}:#{d[:source]}" }.inspect)
    check(report, 'download same.txt display name maps to two distinct real source pairs',
          decisions.count { |d| d[:name] == 'same.txt' } == 2 &&
            decisions.map { |d| d[:source] }.uniq.size == decisions.size)
  end

  def run_download_registered_io(report, root, scp, approval)
    report.section('Download 2/2: caller-opened sink IO with the same display name, registered')

    sink_path = File.join(root, 'dn', 'sink-ok.txt')
    caller_io = File.open(sink_path, 'wb')
    approval.register('/virtual/dn/one/same.txt', caller_io, direction: :download)

    peer = DownloadPeer.new([[:file, 'same.txt', 0o644, CONTENTS[:dn_io_ok]]])
    result = perform_download(scp, '/virtual/dn/one/same.txt', caller_io,
                              { :scope => approval }, peer)
    channel = result[:channel]

    check(report, 'registered IO download completed without error',
          channel.process_error.nil? && channel.close_error.nil?,
          [channel.process_error, channel.close_error].compact.map(&:message).join(' | '))
    check(report, "caller's sink IO is still open after success", !caller_io.closed?)
    caller_io.flush
    caller_io.close
    check(report, 'caller-owned File sink contains the exact approved bytes',
          File.binread(sink_path) == CONTENTS[:dn_io_ok])
    decisions = decision_summary(channel)
    check(report, 'ledger allowed the IO sink bound to the caller object and remote source',
          decisions.size == 1 && decisions.first[:allowed] && decisions.first[:name] == 'same.txt' &&
            decisions.first[:source] == '/virtual/dn/one/same.txt' &&
            decisions.first[:target].include?('File') && decisions.first[:target].include?('sink-ok.txt'),
          decisions.inspect)

    # Negative download IO with a colliding display name and no registration.
    late_path = File.join(root, 'dn', 'sink-late.txt')
    late_sink = File.open(late_path, 'wb')
    late_peer = DownloadPeer.new([[:file, 'same.txt', 0o644, CONTENTS[:dn_io_late]]])
    late_result = perform_download(scp, '/virtual/dn/late/same.txt', late_sink,
                                   { :scope => approval }, late_peer)
    late_channel = late_result[:channel]
    check(report, 'unregistered download IO finishes cleanly while bytes are discarded',
          late_channel.process_error.nil? && late_channel.close_error.nil?,
          [late_channel.process_error, late_channel.close_error].compact.map(&:message).join(' | '))
    check(report, 'unregistered sink received no bytes and remains open',
          !late_sink.closed? && late_sink.size == 0)
    late_sink.flush
    late_sink.close
    check(report, 'unregistered sink file is empty on disk', File.size(late_path) == 0)
    check(report, 'rejected download IO bytes were drained',
          late_channel[:discarded_bytes] == CONTENTS[:dn_io_late].bytesize)
    late_decisions = decision_summary(late_channel)
    check(report, 'ledger rejected the colliding-name IO by its real remote source',
          late_decisions.size == 1 && !late_decisions.first[:allowed] &&
            late_decisions.first[:name] == 'same.txt' &&
            late_decisions.first[:source] == '/virtual/dn/late/same.txt',
          late_decisions.inspect)

    # Failure lifecycle for a caller-owned download sink.
    fail_path = File.join(root, 'dn', 'sink-fail.txt')
    fail_sink = File.open(fail_path, 'wb')
    approval.register('/virtual/dn/fail/same.txt', fail_sink, direction: :download)
    partial = CONTENTS[:dn_fail].byteslice(0, 11)
    fail_peer = DownloadPeer.new([[:file, 'same.txt', 0o644, CONTENTS[:dn_fail]]],
                                 :fail_partial => partial.bytesize)
    fail_result = perform_download(scp, '/virtual/dn/fail/same.txt', fail_sink,
                                    { :scope => approval }, fail_peer)
    fail_channel = fail_result[:channel]
    check(report, 'download failure surfaces Net::SCP::Error with exit status 1',
          fail_channel.close_error.is_a?(Net::SCP::Error) &&
            /SCP did not finish successfully \(1\)/.match?(fail_channel.close_error.message),
          fail_channel.close_error.class.name + ': ' + fail_channel.close_error.message.to_s)
    check(report, "caller's download sink is NOT closed by the library after failure",
          !fail_sink.closed?)
    fail_sink.flush
    fail_sink.close
    check(report, 'caller sink keeps only the bytes actually written before failure',
          File.binread(fail_path) == partial,
          "disk=#{File.binread(fail_path).inspect} expected=#{partial.inspect}")
  end
  end

end

if __FILE__ == $0
  report = ScopeAcceptance::Runner.new.run
  exit(report.passed? ? 0 : 1)
end
