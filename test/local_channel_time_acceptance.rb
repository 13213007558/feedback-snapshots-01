#!/usr/bin/env ruby
# frozen_string_literal: true

# Local-channel-substitute acceptance for "保留文件时间的最小披露"
# (minimal disclosure of preserved file times) in Net::SCP.
#
# It runs the REAL Net::SCP upload/download state machines against a local
# channel double backed by a UNIX socket pair. The other end of the pair is a
# tiny, protocol-faithful SCP peer (the external archive / the remote source)
# that persists files into real temporary directories. There is no SSH server,
# no network and no test framework dependency beyond net-ssh (loaded via the
# .feedback bundle or the vendored gem).
#
# Evidence checked:
#   1. the exact T time records the client actually writes to the channel,
#   2. the C/D mode directives and the downloaded artifact's real mode + times,
#   3. the ACK confirmations exchanged with the peer,
#   4. the recognizable Net::SCP::TimePolicyError result for an incomplete
#      approval scope (raised before any channel opens).
#
# Run:
#   sh .feedback/ruby-env.sh ruby test/local_channel_time_acceptance.rb
#   ruby test/local_channel_time_acceptance.rb   # with net-ssh on the load path

require 'socket'
require 'thread'
require 'tmpdir'
require 'fileutils'
require 'time'

$stdout.sync = true
$stderr.sync = true

begin
  require 'net/ssh'
rescue LoadError
  vendored = File.expand_path('../.venv/gems/ruby/3.3.0/gems/net-ssh-8.2.0/lib', __dir__)
  $LOAD_PATH.unshift(vendored) if File.directory?(vendored)
  require 'net/ssh'
end
$LOAD_PATH.unshift(File.expand_path('../lib', __dir__))
require 'net/scp'

File.umask(0o022)

# ---------------------------------------------------------------------------
# Deterministic fixtures: an executable small build artifact carrying
# fictional internal times, plus an ordinary remote copy with its own times.
# ---------------------------------------------------------------------------
ARTIFACT_NAME = 'build-artifact.sh'
ARTIFACT_CONTENT = "#!/bin/sh\necho 'build ok'\n"

# The artifact's own (internal-only) build/access times -- fictional but fixed.
SOURCE_MTIME = Time.utc(2025, 11, 20, 9, 30, 0, 123_456)
SOURCE_ATIME = Time.utc(2025, 11, 20, 9, 31, 0, 654_321)

# The only times the upload approval allows the external archive to see.
DISCLOSURE_MTIME = Time.utc(2026, 1, 1, 0, 0, 0, 0)
DISCLOSURE_ATIME = Time.utc(2026, 1, 1, 0, 0, 0, 0)

# Ordinary times announced by the remote peer on a download.
REMOTE_MTIME = Time.utc(2026, 6, 7, 12, 0, 0, 111_111)
REMOTE_ATIME = Time.utc(2026, 6, 7, 12, 5, 0, 222_222)

# Locally approved replacement times for the fixed download policy.
LOCAL_MTIME = Time.utc(2026, 7, 1, 8, 0, 0, 333_333)
LOCAL_ATIME = Time.utc(2026, 7, 1, 8, 1, 0, 444_444)

REPORT = []
FAILURES = []

def check(label, condition, detail = nil)
  if condition
    REPORT << "PASS  #{label}"
    puts "PASS  #{label}"
  else
    FAILURES << [label, detail]
    REPORT << "FAIL  #{label}#{detail ? " -- #{detail}" : ''}"
    puts "FAIL  #{label} -- #{detail.inspect}"
  end
end

def section(title)
  puts
  puts '=' * 78
  puts title
  puts '=' * 78
end

def same_time?(actual, expected)
  actual.is_a?(Time) && actual.to_i == expected.to_i && actual.usec == expected.usec
end

# ---------------------------------------------------------------------------
# A minimal SCP peer speaking the byte protocol on one end of a socket pair.
# It records every directive/ack so the transfer can be reconciled from both
# sides of the local channel substitute.
# ---------------------------------------------------------------------------
class ScpPeer
  attr_reader :events, :sent_t_lines, :sent_c_lines, :recv_t_lines,
              :acks_sent, :acks_received, :files, :dirs, :error

  def initialize(io, role:, root:, file_name: ARTIFACT_NAME, file_mode: 0o755,
                 file_data: ARTIFACT_CONTENT, times: nil, send_times: true)
    @io = io
    @role = role                    # :upload_receiver (scp -t) or :download_sender (scp -f)
    @root = root
    @file_name = file_name
    @file_mode = file_mode
    @file_data = file_data
    @times = times                  # { mtime: Time, atime: Time } for download T
    @send_times = send_times
    @events = []
    @sent_t_lines = []
    @sent_c_lines = []
    @recv_t_lines = []
    @acks_sent = 0
    @acks_received = 0
    @files = []
    @dirs = []
    @pending_mtime = nil
    @pending_atime = nil
    @error = nil
  end

  def run
    if @role == :upload_receiver
      run_receiver
    else
      run_sender
    end
  rescue EOFError, IOError, Errno::EPIPE, Errno::EBADF
    # The client closed the channel; the peer process exits normally.
  rescue => e
    @error = e
  ensure
    @io.close rescue nil
  end

  private

  def send_ack
    @io.write("\0")
    @acks_sent += 1
    @events << [:peer_send_ack]
  end

  def read_ack(label)
    byte = @io.read(1)
    raise "peer expected ACK after #{label}, got #{byte.inspect}" unless byte == "\0"
    @acks_received += 1
    @events << [:peer_recv_ack, label]
  end

  def read_exact(size)
    data = +''
    while data.bytesize < size
      chunk = @io.readpartial(size - data.bytesize)
      raise EOFError, "short read: wanted #{size}, got #{data.bytesize}" if chunk.nil? || chunk.empty?
      data << chunk
    end
    data
  end

  def run_receiver
    send_ack # remote scp -t announces readiness with a NUL.

    loop do
      line = @io.readline("\n")
      @events << [:peer_recv_line, line.strip]
      kind = line[0]
      case kind
      when 'T'
        @recv_t_lines << line.strip
        parts = line[1..-1].strip.split(/ /).map(&:to_i)
        @pending_mtime = Time.at(parts[0], parts[1])
        @pending_atime = Time.at(parts[2], parts[3])
        send_ack
      when 'D'
        mode_s, _size, name = line[1..-1].split(/ /, 3)
        mode = mode_s.to_i(8)
        path = File.join(@root, name.chomp)
        Dir.mkdir(path, mode & 0o777) unless File.exist?(path)
        File.chmod(mode & 0o777, path)
        @dirs << { name: name.chomp, mode: mode & 0o777 }
        send_ack
      when 'C'
        mode_s, size_s, name = line[1..-1].split(/ /, 3)
        mode = mode_s.to_i(8)
        size = size_s.to_i
        name = name.chomp
        send_ack # C directive accepted.

        data = read_exact(size)
        marker = @io.read(1) # sender's end-of-data NUL.
        raise "expected end-of-data NUL marker, got #{marker.inspect}" unless marker == "\0"

        path = File.join(@root, name)
        File.binwrite(path, data)
        File.chmod(mode & 0o777, path)
        File.utime(@pending_atime, @pending_mtime, path) if @pending_mtime
        @files << {
          name: name, mode: mode & 0o777, size: data.bytesize, data: data,
          mtime: @pending_mtime, atime: @pending_atime
        }
        @pending_mtime = @pending_atime = nil
        send_ack # final receiver confirmation.
      when 'E'
        @events << [:peer_recv_end]
        send_ack
      when "\0"
        @events << [:peer_recv_nul_out_of_band]
      else
        @events << [:peer_unknown_directive, line.inspect]
      end
    end
  end

  def run_sender
    readiness = @io.read(1) # client's initial readiness NUL from download_start_state.
    raise "peer expected initial client NUL, got #{readiness.inspect}" unless readiness == "\0"
    @acks_received += 1

    if @send_times && @times
      t = @times
      line = "T%d %d %d %d\n" % [
        t[:mtime].to_i, t[:mtime].usec,
        t[:atime].to_i, t[:atime].usec
      ]
      @io.write(line)
      @sent_t_lines << line.strip
      @events << [:peer_send_t, line.strip]
      read_ack('T')
    end

    path = File.join(@root, @file_name)
    data = File.binread(path)
    line = "C%04o %d %s\n" % [@file_mode & 0o7777, data.bytesize, @file_name]
    @io.write(line)
    @sent_c_lines << line.strip
    @events << [:peer_send_c, line.strip]
    read_ack('C')

    @io.write(data)
    @io.write("\0") # end-of-data marker.
    @events << [:peer_send_data, data.bytesize]

    read_ack('final') # client's finish_read confirmation.
  end
end

# ---------------------------------------------------------------------------
# A channel double implementing the small Net::SSH::Connection::Channel
# surface Net::SCP drives: property hash, callback registration, send_data,
# eof!/close, wait. Incoming bytes are pumped on a reader thread exactly like
# the SSH event loop would deliver them.
# ---------------------------------------------------------------------------
class FakeChannel
  EXIT_DATA = Struct.new(:code) do
    def read_long; code; end
  end

  EOF = Object.new

  attr_reader :props, :sent_payloads, :error, :command

  def initialize(io)
    @io = io
    @props = {}
    @data_callbacks = []
    @process_callbacks = []
    @close_callbacks = []
    @exit_status_callback = nil
    @sent_payloads = []
    @incoming = Queue.new
    @closed = false
    @close_fired = false
    @finished = false
    @error = nil
    @command = nil
    @reader = nil
  end

  def [](key); @props[key]; end
  def []=(key, value); @props[key] = value; end

  def on_data(&block); @data_callbacks << block; end
  def on_process(&block); @process_callbacks << block; end
  def on_close(&block); @close_callbacks << block; end
  def on_extended_data(&_block); end
  def on_request(_type, &block); @exit_status_callback = block; end

  def exec(command, &block)
    @command = command
    block.call(self, true)
    pump! # initial state kick (download_start sends its readiness NUL).
    start_reader!
  end

  def send_data(data)
    @sent_payloads << data.dup
    @io.write(data)
  end

  def eof!
    @io.close_write rescue nil
  end

  def close
    @closed = true
    @io.close rescue nil
  end

  def active?; !@closed; end
  def closing?; @close_fired; end

  # Drives the real state machine on the calling thread (the same thread that
  # called upload!/download!, mirroring the SSH event loop pump) while the
  # reader thread only delivers bytes into @incoming. Pumping once per tick
  # also advances states that send a chunk and wait for the next process pass
  # (the end-of-data NUL), which no incoming byte would otherwise trigger.
  def wait(timeout: 30)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until @finished
      drain_incoming!
      pump! unless @finished
      raise @error if @error
      break if @finished

      if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
        state = @props[:state].inspect
        aborted = @props[:aborted].inspect
        raise "local channel double timed out (state=#{state}, aborted=#{aborted}, error=#{@error&.message})"
      end
      sleep 0.005
    end
    raise @error if @error
    self
  end

  def client_wire_bytes
    @sent_payloads.join
  end

  private

  def start_reader!
    @reader = Thread.new do
      begin
        while (chunk = @io.readpartial(65_536))
          @incoming.push(chunk)
        end
      rescue EOFError, IOError, Errno::EPIPE, Errno::EBADF
        # peer closed
      rescue => e
        @incoming.push([:reader_error, e])
      ensure
        @incoming.push(EOF)
      end
    end
  end

  def drain_incoming!
    loop do
      item =
        begin
          @incoming.pop(true)
        rescue ThreadError
          break
        end

      if item == EOF
        fire_close!
      elsif item.is_a?(Array) && item.first == :reader_error
        @error ||= item.last
        fire_close!
      else
        @data_callbacks.each { |callback| callback.call(self, item) }
        pump!
      end
    end
  end

  def pump!
    @process_callbacks.each { |callback| callback.call(self) }
  rescue => e
    @error = e
    @closed = true
    @io.close rescue nil
    fire_close!
    raise
  end

  def fire_close!
    return if @close_fired
    @close_fired = true
    begin
      @props[:exit] = 0
      @exit_status_callback&.call(self, EXIT_DATA.new(0))
      @close_callbacks.each { |callback| callback.call(self) }
    rescue => e
      @error ||= e
    ensure
      @finished = true
    end
  end
end

class FakeSession
  attr_reader :logger, :last_channel, :channels_opened

  def initialize(client_io)
    @client_io = client_io
    @channels_opened = 0
    @last_channel = nil
    @logger = nil
  end

  def open_channel
    @channels_opened += 1
    @last_channel = FakeChannel.new(@client_io)
    yield @last_channel
    @last_channel
  end
end

class RecordingSession
  attr_reader :logger, :channels_opened

  def initialize
    @channels_opened = 0
    @logger = nil
  end

  def open_channel
    @channels_opened += 1
    raise 'approval validation must run before opening a channel'
  end
end

# Runs one transfer over a fresh socket pair and peer thread. +root+ is the
# real directory the peer reads from (download) or writes into (upload).
def with_local_transfer(role, root, peer_options)
  client_io, peer_io = Socket.pair(Socket::AF_UNIX, Socket::SOCK_STREAM)
  peer = ScpPeer.new(peer_io, role: role, root: root, **peer_options)
  peer_thread = Thread.new { peer.run }
  session = FakeSession.new(client_io)
  scp = Net::SCP.new(session)
  begin
    yield scp, session, peer
    peer_thread.join(15)
    check("peer thread finished cleanly (#{role})", peer.error.nil?, peer.error&.message)
  rescue => transfer_error
    puts "DIAG transfer raised: #{transfer_error.class}: #{transfer_error.message}"
    puts "DIAG peer.error=#{peer.error.class}: #{peer.error.message if peer.error}"
    puts "DIAG peer.events=#{peer.events.inspect[0, 3000]}"
    ch = session.last_channel
    puts "DIAG client state=#{ch&.props&.[](:state).inspect} aborted=#{ch&.props&.[](:aborted).inspect}"
    puts "DIAG client sent=#{ch&.client_wire_bytes.inspect[0, 3000]}"
    puts "DIAG client error=#{ch&.error.class}: #{ch&.error.message if ch&.error}"
    raise
  ensure
    client_io.close rescue nil
    peer_io.close rescue nil
    peer_thread.kill rescue nil if peer_thread.alive?
  end
  [session, peer]
end

def extract_t_directives(wire)
  wire.scan(/T\d+ \d+ \d+ \d+\n/).map(&:strip)
end

def extract_c_directive(wire)
  wire[/C[0-7]{4} \d+ [^\n]+\n/]&.strip
end

# ---------------------------------------------------------------------------
# Main scenario
# ---------------------------------------------------------------------------
Dir.mktmpdir('net-scp-time-accept-') do |tmp|
  puts "Temporary evidence root: #{tmp}"

  internal_dir = File.join(tmp, 'internal')
  archive_dir = File.join(tmp, 'archive')
  remote_dir = File.join(tmp, 'remote')
  dl_ignore = File.join(tmp, 'dl-ignore')
  dl_preserve = File.join(tmp, 'dl-preserve')
  dl_fixed = File.join(tmp, 'dl-fixed')
  [internal_dir, archive_dir, remote_dir, dl_ignore, dl_preserve, dl_fixed].each do |dir|
    Dir.mkdir(dir)
  end

  # The executable fixture with fictional internal times.
  source_path = File.join(internal_dir, ARTIFACT_NAME)
  File.binwrite(source_path, ARTIFACT_CONTENT)
  File.chmod(0o755, source_path)
  File.utime(SOURCE_ATIME, SOURCE_MTIME, source_path)

  # The ordinary remote copy used by the download peers.
  remote_path = File.join(remote_dir, ARTIFACT_NAME)
  File.binwrite(remote_path, ARTIFACT_CONTENT)
  File.chmod(0o755, remote_path)
  File.utime(REMOTE_ATIME, REMOTE_MTIME, remote_path)

  shared_policy = Net::SCP::TimePolicy.new(
    upload: { mtime: DISCLOSURE_MTIME, atime: DISCLOSURE_ATIME },
    download: :ignore
  )

  expected_upload_t = 'T%d %d %d %d' % [
    DISCLOSURE_MTIME.to_i, DISCLOSURE_MTIME.usec,
    DISCLOSURE_ATIME.to_i, DISCLOSURE_ATIME.usec
  ]
  expected_remote_t = 'T%d %d %d %d' % [
    REMOTE_MTIME.to_i, REMOTE_MTIME.usec,
    REMOTE_ATIME.to_i, REMOTE_ATIME.usec
  ]

  # -------------------------------------------------------------------------
  section('1) UPLOAD -- declared disclosure rule over the local channel substitute')
  # -------------------------------------------------------------------------
  upload_session, upload_peer = with_local_transfer(
    :upload_receiver, archive_dir, { file_name: ARTIFACT_NAME }
  ) do |scp, session, _peer|
    channel = scp.upload!(source_path, ARTIFACT_NAME, time_policy: shared_policy)
    upload_channel = session.last_channel
    check('upload! returned the channel double', channel.equal?(upload_channel))
    check('upload command requests -p for the fixed T rule',
          upload_channel.command == 'scp -t -p ' + Shellwords.shellescape(ARTIFACT_NAME),
          upload_channel.command)
    t_lines = extract_t_directives(upload_channel.client_wire_bytes)
    check('client actually wrote exactly the declared T record',
          t_lines == [expected_upload_t], "wire T=#{t_lines.inspect} expected=#{expected_upload_t.inspect}")
    leaked = extract_t_directives(upload_channel.client_wire_bytes).any? do |line|
      line.include?(SOURCE_MTIME.to_i.to_s) || line.include?(SOURCE_ATIME.to_i.to_s)
    end
    check('the internal source build/access epochs never appear in the T record', !leaked)
    c_line = extract_c_directive(upload_channel.client_wire_bytes)
    check('client announced the executable mode C0755', c_line&.start_with?('C0755 '), c_line)
    check('client sent the end-of-data NUL marker', upload_channel.client_wire_bytes.end_with?("\0"))
  end

  upload_peer_file = File.join(archive_dir, ARTIFACT_NAME)
  check('peer archived the artifact with identical content',
        File.exist?(upload_peer_file) && File.binread(upload_peer_file) == ARTIFACT_CONTENT)
  upload_mode = File.stat(upload_peer_file).mode & 0o7777
  check('archived artifact keeps the executable bit (mode 0755)',
        upload_mode == 0o755, format('%04o', upload_mode))
  archived_mtime = File.mtime(upload_peer_file)
  archived_atime = File.atime(upload_peer_file)
  check('peer-applied archive mtime is the disclosed fictional time',
        same_time?(archived_mtime, DISCLOSURE_MTIME), archived_mtime.inspect)
  check('peer-applied archive atime is the disclosed fictional time',
        same_time?(archived_atime, DISCLOSURE_ATIME), archived_atime.inspect)
  check('peer recorded the same T line from the wire',
        upload_peer.recv_t_lines == [expected_upload_t], upload_peer.recv_t_lines.inspect)
  check('peer confirmed the full handshake (initial/T/C/final acks)',
        upload_peer.acks_sent == 4, "acks_sent=#{upload_peer.acks_sent}")
  check('peer recorded the C0755 directive',
        upload_peer.files.size == 1 && upload_peer.files.first[:mode] == 0o755,
        upload_peer.files.inspect)
  check('local source fixture keeps its internal fictional times',
        same_time?(File.mtime(source_path), SOURCE_MTIME) &&
          same_time?(File.atime(source_path), SOURCE_ATIME),
        "#{File.mtime(source_path).inspect} / #{File.atime(source_path).inspect}")
  puts "    evidence: client T=#{expected_upload_t}"
  puts "    evidence: peer acks sent=#{upload_peer.acks_sent}, archived mode=%04o mtime=#{archived_mtime.utc.iso8601(6)}" % upload_mode

  # -------------------------------------------------------------------------
  section('2) DOWNLOAD with local policy :ignore -- ordinary remote T is received but not written')
  # -------------------------------------------------------------------------
  ignore_dest = File.join(dl_ignore, ARTIFACT_NAME)
  _session, ignore_peer = with_local_transfer(
    :download_sender, remote_dir,
    { file_name: ARTIFACT_NAME, file_mode: 0o755,
      times: { mtime: REMOTE_MTIME, atime: REMOTE_ATIME }, send_times: true }
  ) do |scp, session, peer|
    scp.download!(ARTIFACT_NAME, ignore_dest, time_policy: shared_policy)
    ch = session.last_channel
    check('download ignore command does not request -p',
          ch.command == 'scp -f ' + Shellwords.shellescape(ARTIFACT_NAME), ch.command)
    check('peer sent the ordinary remote T record',
          peer.sent_t_lines == [expected_remote_t], peer.sent_t_lines.inspect)
    check('client acknowledged the T/C/data/final handshake',
          peer.acks_received == 4, "acks=#{peer.acks_received}")
  end

  check('downloaded ignore artifact content matches', File.binread(ignore_dest) == ARTIFACT_CONTENT)
  ignore_mode = File.stat(ignore_dest).mode & 0o777
  check('downloaded ignore artifact keeps execute bits (mode 0755)',
        ignore_mode == 0o755, format('%04o', ignore_mode))
  ignore_mtime = File.mtime(ignore_dest)
  check('ignore policy did not write the ordinary remote mtime',
        ignore_mtime.to_i != REMOTE_MTIME.to_i, "local mtime=#{ignore_mtime.utc.iso8601}")
  check('ignore policy leaves a fresh local creation time',
        (Time.now - ignore_mtime).abs < 120, ignore_mtime.inspect)
  puts "    evidence: remote T=#{ignore_peer.sent_t_lines.first}"
  puts "    evidence: local ignore mode=%04o mtime=#{ignore_mtime.utc.iso8601(6)} (remote #{REMOTE_MTIME.utc.iso8601})" % ignore_mode

  # -------------------------------------------------------------------------
  section('3) DOWNLOAD with local policy :preserve -- received remote times are written')
  # -------------------------------------------------------------------------
  preserve_dest = File.join(dl_preserve, ARTIFACT_NAME)
  _session, preserve_peer = with_local_transfer(
    :download_sender, remote_dir,
    { file_name: ARTIFACT_NAME, file_mode: 0o755,
      times: { mtime: REMOTE_MTIME, atime: REMOTE_ATIME }, send_times: true }
  ) do |scp, session, peer|
    scp.download!(ARTIFACT_NAME, preserve_dest, download_times: :preserve)
    ch = session.last_channel
    check('download preserve command requests -p',
          ch.command == 'scp -f -p ' + Shellwords.shellescape(ARTIFACT_NAME), ch.command)
    check('preserve peer handshake completed', peer.acks_received == 4,
          "acks=#{peer.acks_received} error=#{peer.error&.message}")
  end

  check('preserve artifact content matches', File.binread(preserve_dest) == ARTIFACT_CONTENT)
  preserve_mode = File.stat(preserve_dest).mode & 0o777
  check('preserve artifact keeps executable mode 0755',
        preserve_mode == 0o755, format('%04o', preserve_mode))
  check('preserve wrote the remote mtime (with microseconds)',
        same_time?(File.mtime(preserve_dest), REMOTE_MTIME), File.mtime(preserve_dest).inspect)
  check('preserve wrote the remote atime (with microseconds)',
        same_time?(File.atime(preserve_dest), REMOTE_ATIME), File.atime(preserve_dest).inspect)
  puts "    evidence: local preserve mode=%04o mtime=#{File.mtime(preserve_dest).utc.iso8601(6)}" % preserve_mode

  # -------------------------------------------------------------------------
  section('4) DOWNLOAD with fixed local rule -- approved times override the remote T')
  # -------------------------------------------------------------------------
  fixed_dest = File.join(dl_fixed, ARTIFACT_NAME)
  _session, fixed_peer = with_local_transfer(
    :download_sender, remote_dir,
    { file_name: ARTIFACT_NAME, file_mode: 0o755,
      times: { mtime: REMOTE_MTIME, atime: REMOTE_ATIME }, send_times: true }
  ) do |scp, session, peer|
    scp.download!(ARTIFACT_NAME, fixed_dest,
                  download_times: { mtime: LOCAL_MTIME, atime: LOCAL_ATIME })
    ch = session.last_channel
    check('fixed download command does not request -p',
          ch.command == 'scp -f ' + Shellwords.shellescape(ARTIFACT_NAME), ch.command)
    check('fixed download still consumed and acked the ordinary remote T',
          peer.sent_t_lines.size == 1 && peer.acks_received == 4,
          "t=#{peer.sent_t_lines.inspect} acks=#{peer.acks_received}")
  end

  check('fixed artifact content matches', File.binread(fixed_dest) == ARTIFACT_CONTENT)
  fixed_mode = File.stat(fixed_dest).mode & 0o777
  check('fixed artifact keeps executable mode 0755',
        fixed_mode == 0o755, format('%04o', fixed_mode))
  check('fixed policy wrote the approved local mtime',
        same_time?(File.mtime(fixed_dest), LOCAL_MTIME), File.mtime(fixed_dest).inspect)
  check('fixed policy wrote the approved local atime',
        same_time?(File.atime(fixed_dest), LOCAL_ATIME), File.atime(fixed_dest).inspect)
  check('fixed policy did not adopt the ordinary remote time',
        File.mtime(fixed_dest).to_i != REMOTE_MTIME.to_i)
  puts "    evidence: local fixed mode=%04o mtime=#{File.mtime(fixed_dest).utc.iso8601(6)}" % fixed_mode

  # -------------------------------------------------------------------------
  section('5) Incomplete approval scope -- a recognizable caller result, no channel')
  # -------------------------------------------------------------------------
  # 5a. A fixed rule named without its times is an incomplete declaration.
  recording = RecordingSession.new
  scp = Net::SCP.new(recording)
  recognized = nil
  begin
    scp.upload!(source_path, ARTIFACT_NAME, upload_times: :declared)
  rescue Net::SCP::TimePolicyError => e
    recognized = e
  rescue => e
    recognized = e
  end
  check('bare :declared upload rule raises Net::SCP::TimePolicyError',
        recognized.is_a?(Net::SCP::TimePolicyError), recognized.class.inspect)
  check('error carries stable code :missing_declared_times',
        recognized&.code == :missing_declared_times, recognized&.code&.inspect)
  check('error remains a Net::SCP::Error for existing handlers',
        recognized.is_a?(Net::SCP::Error))
  check('no channel was opened for the incomplete declaration',
        recording.channels_opened == 0, "opened=#{recording.channels_opened}")
  puts "    recognized result: #{recognized.class} code=#{recognized&.code} " \
       "missing=#{recognized&.missing.inspect} message=#{recognized&.message}"

  # 5b. A shared approval covering only upload must not silently drive download.
  upload_only_policy = Net::SCP::TimePolicy.new(
    upload: { mtime: DISCLOSURE_MTIME, atime: DISCLOSURE_ATIME }
  )
  recording2 = RecordingSession.new
  scp2 = Net::SCP.new(recording2)
  recognized2 = nil
  begin
    scp2.download!(ARTIFACT_NAME, File.join(dl_ignore, 'should-not-exist.sh'),
                   time_policy: upload_only_policy)
  rescue Net::SCP::TimePolicyError => e
    recognized2 = e
  rescue => e
    recognized2 = e
  end
  check('policy missing the download direction raises TimePolicyError',
        recognized2.is_a?(Net::SCP::TimePolicyError), recognized2.class.inspect)
  check('error code is :incomplete_scope with missing [:download]',
        recognized2&.code == :incomplete_scope && recognized2&.missing == [:download],
        "#{recognized2&.code} #{recognized2&.missing.inspect}")
  check('no channel opened for the out-of-scope download',
        recording2.channels_opened == 0, "opened=#{recording2.channels_opened}")
  check('no destination file was created for the rejected download',
        !File.exist?(File.join(dl_ignore, 'should-not-exist.sh')))
  puts "    recognized result: #{recognized2.class} code=#{recognized2&.code} " \
       "missing=#{recognized2&.missing.inspect} message=#{recognized2&.message}"

  # 5c. Caller-side handling pattern: translate the recognizable error into a
  #     structured outcome without rescuing broad Exception.
  caller_outcome =
    begin
      scp.upload!(source_path, ARTIFACT_NAME,
                  time_policy: Net::SCP::TimePolicy.new(download: :ignore))
      { accepted: true }
    rescue Net::SCP::TimePolicyError => e
      { accepted: false, reason: e.code, missing: e.missing }
    end
  check('caller can map the rejection to a structured result',
        caller_outcome == { accepted: false, reason: :incomplete_scope, missing: [:upload] },
        caller_outcome.inspect)
  puts "    caller outcome: #{caller_outcome.inspect}"

  # -------------------------------------------------------------------------
  section('SUMMARY')
  if FAILURES.empty?
    puts 'ALL LOCAL-CHANNEL TIME ACCEPTANCE CHECKS PASSED'
    exit 0
  else
    puts "#{FAILURES.size} CHECK(S) FAILED:"
    FAILURES.each { |label, detail| puts "  - #{label}#{detail ? " (#{detail.inspect})" : ''}" }
    exit 1
  end
end

