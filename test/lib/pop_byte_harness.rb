# frozen_string_literal: true

# Scripted, deterministic local POP3 endpoint for the byte-level
# compatibility acceptance suite in test/net/pop/test_pop_byte_acceptance.rb.
#
# The endpoint serves one fixed "normal" message that contains blank lines
# and body lines beginning with a dot (including a lone dot line and a
# double-dot line), plus a second message carrying a recognizable marker.
# Every response is written through a selectable segmentation schedule so
# that the client's buffered multi-line reader (Net::InternetMessageIO) is
# exercised at arbitrary write boundaries, including inside CRLF pairs and
# inside the POP3 end-of-message terminator.
#
# The server speaks just enough POP3 (USER/PASS/STAT/LIST/UIDL/TOP/RETR/
# QUIT) on a real loopback TCPServer; the protocol driver itself works on
# any IO, which keeps the fixture reusable.

require "socket"
require "thread"

module PopByteHarness
  HOST = "127.0.0.1"
  USER = "archive"
  PASSWORD = "byte-secret"

  MESSAGE_MARKER = "BYTE-MATRIX-MESSAGE-57418"
  NEXT_MARKER = "NEXT-ITEM-MARKER-57418"
  UID_1 = "pop-byte-uid-57418-0001"
  UID_2 = "pop-byte-uid-57418-0002"

  PREVIEW_BODY_LINES = 7
  FAULT_PREFIX_LINE_COUNT = 11

  # Logical message bytes: CRLF terminated lines, POP dot-escaping NOT
  # applied. This is exactly what the business must receive after the
  # client removes protocol dot-stuffing and consumes the terminator.
  def self.logical_bytes(lines)
    lines.map { |line| "#{line}\r\n".b }.join.b
  end

  # Header block of the first message, without the empty separator line.
  HEADER_LINES = [
    "From: Archive Runner <archive@example.test>",
    "To: Keeper <keeper@example.test>",
    "Subject: Byte-level POP acceptance #{MESSAGE_MARKER}",
    "Date: Sun, 07 Dec 2026 09:00:00 +0000",
    "Message-ID: <byte-matrix-57418@example.test>",
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=UTF-8",
    "Content-Transfer-Encoding: 8bit",
  ].freeze

  # Body lines of the first message. The ordering deliberately places blank
  # lines and every dot-stuffing shape inside the first seven body lines so
  # that a TOP preview also crosses all of them.
  BODY_LINES = [
    "归档正文第一行 archive body line one #{MESSAGE_MARKER}",
    "",
    ".leading-dot-line-#{MESSAGE_MARKER}",
    "..double-dot-line-#{MESSAGE_MARKER}",
    "",
    "middle.dot.untouched-#{MESSAGE_MARKER}",
    ".",
    "  indented line with leading spaces stays intact",
    "tail body line #{MESSAGE_MARKER} end",
  ].freeze

  SECOND_HEADER_LINES = [
    "From: Next Runner <next@example.test>",
    "To: Keeper <keeper@example.test>",
    "Subject: #{NEXT_MARKER} follow-up item",
    "Date: Sun, 07 Dec 2026 10:00:00 +0000",
    "Message-ID: <next-item-57418@example.test>",
    "Content-Type: text/plain; charset=UTF-8",
  ].freeze

  SECOND_BODY_LINES = [
    "#{NEXT_MARKER} body payload begins",
    ".second-dot-line-#{NEXT_MARKER}",
    "识别标记 second-item-byte-marker-57418",
    "#{NEXT_MARKER} body payload ends",
  ].freeze

  CANONICAL_MESSAGE = logical_bytes(HEADER_LINES + [""] + BODY_LINES)
  SECOND_MESSAGE = logical_bytes(SECOND_HEADER_LINES + [""] + SECOND_BODY_LINES)

  # Every segmentation schedule used by the matrix. Each one cuts the same
  # wire byte stream differently; the recovered bytes must be identical.
  SEGMENT_PROFILES = %i[whole line byte fixed3 fixed7 seeded57418].freeze

  # Apply RFC 1939 dot-stuffing to one logical line (a leading dot is
  # doubled) and terminate it with CRLF.
  def self.wire_line(line)
    stuffed = line.start_with?(".") ? "." + line : line
    "#{stuffed}\r\n".b
  end

  # Complete multi-line response payload for the given logical lines,
  # including the POP3 end-of-message "." CRLF terminator.
  def self.message_payload(lines)
    lines.map { |line| wire_line(line) }.join.b + ".\r\n".b
  end

  def self.all_lines(number)
    case number
    when 1 then HEADER_LINES + [""] + BODY_LINES
    when 2 then SECOND_HEADER_LINES + [""] + SECOND_BODY_LINES
    else raise ArgumentError, "unknown message number #{number}"
    end
  end

  # Logical lines a TOP response must carry: headers, the empty header/body
  # separator, then the requested number of body lines.
  def self.top_lines(number, body_line_count)
    headers = number == 1 ? HEADER_LINES : SECOND_HEADER_LINES
    body = number == 1 ? BODY_LINES : SECOND_BODY_LINES
    headers + [""] + body.first(body_line_count)
  end

  # Logical chunk sequence the block reader must deliver for a message:
  # one decoded (dot-unescaped) CRLF-terminated line per logical line.
  def self.decoded_chunks(number)
    all_lines(number).map { |line| "#{line}\r\n".b }
  end

  # Split +wire+ into write segments according to +profile+.
  def self.segments(wire, profile)
    wire = wire.b
    case profile
    when :whole
      [wire]
    when :line
      wire.each_line.to_a
    when :byte
      wire.bytes.map { |byte| byte.chr.b }
    when :fixed3
      wire.bytes.each_slice(3).map { |chunk| chunk.pack("C*").b }
    when :fixed7
      wire.bytes.each_slice(7).map { |chunk| chunk.pack("C*").b }
    when :seeded57418
      segments = []
      position = 0
      seed = 57_418
      while position < wire.bytesize
        seed = (seed * 1_103_515_245 + 12_345) & 0x7fffffff
        size = 1 + (seed % 13)
        size = [size, wire.bytesize - position].min
        segments << wire.byteslice(position, size)
        position += size
      end
      segments
    else
      raise ArgumentError, "unknown segment profile #{profile.inspect}"
    end
  end

  # A scripted server endpoint. One instance binds one loopback listener and
  # serves exactly one accepted POP3 connection in a background thread.
  class Server
    attr_reader :port, :commands, :responses, :fault_fired, :profile, :fault

    def initialize(profile:, fault: nil, host: HOST)
      @profile = profile
      @fault = fault
      @host = host
      @mutex = Mutex.new
      @commands = []
      @responses = []
      @fault_fired = false
      @server = TCPServer.new(@host, 0)
      @port = @server.addr[1]
      @connection = nil
      @thread = Thread.new { accept_and_serve }
    end

    def self.start(profile:, fault: nil)
      new(profile: profile, fault: fault)
    end

    def alive?
      @thread.alive?
    end

    def command_log
      @mutex.synchronize { @commands.dup }
    end

    def shutdown
      @server.close rescue nil
      if @thread&.join(5)
        # joined cleanly
      elsif @thread
        @thread.kill
        @thread.join(1)
      end
      @connection&.close rescue nil
      @server.close rescue nil
    end

    private

    def record_command(line)
      command = line.b.sub(/\r\n\z/, "")
      @mutex.synchronize { @commands << command }
      command
    end

    def record_response(command, wire_bytes, truncated: false)
      @mutex.synchronize do
        @responses << {
          command: command,
          profile: @profile,
          wire_bytes: wire_bytes.bytesize,
          truncated: truncated,
        }
      end
    end

    def accept_and_serve
      client = @server.accept
      @connection = client
      serve(client)
    rescue IOError, Errno::EBADF
      # listener or connection closed during shutdown
    ensure
      client&.close rescue nil
    end

    def serve(sock)
      sock.write("+OK PopByteHarness ready <pop-byte-#{MESSAGE_MARKER}@#{HOST}>\r\n")
      user = nil
      while (raw = sock.gets)
        command = record_command(raw)
        case command
        when /\AUSER (.+)\z/
          user = $1
          write_status(sock, "+OK welcome #{user}")
        when /\APASS (.+)\z/
          write_status(sock, "+OK logged in as #{user || "archive"}")
        when /\AQUIT\z/
          write_status(sock, "+OK bye")
          return
        when /\ASTAT\z/
          write_status(sock, "+OK #{CANONICAL_MESSAGE.bytesize + SECOND_MESSAGE.bytesize} 2")
        when /\ALIST\z/
          wire = "+OK 2 messages\r\n".b
          wire += "#{1} #{CANONICAL_MESSAGE.bytesize}\r\n".b
          wire += "#{2} #{SECOND_MESSAGE.bytesize}\r\n".b
          wire += ".\r\n".b
          write_segmented(sock, "LIST", wire)
        when /\AUIDL(?: (\d+))?\z/
          if $1
            number = $1.to_i
            uid = number == 1 ? UID_1 : UID_2
            write_status(sock, "+OK #{number} #{uid}")
          else
            wire = "+OK\r\n".b
            wire += "1 #{UID_1}\r\n".b
            wire += "2 #{UID_2}\r\n".b
            wire += ".\r\n".b
            write_segmented(sock, "UIDL", wire)
          end
        when /\ATOP (\d+) (\d+)\z/
          number = $1.to_i
          body_lines = $2.to_i
          lines = PopByteHarness.top_lines(number, body_lines)
          respond_message(sock, "TOP #{number} #{body_lines}", "+OK top of message #{number}", lines, fault_kind: :top, number: number)
        when /\ARETR (\d+)\z/
          number = $1.to_i
          lines = PopByteHarness.all_lines(number)
          respond_message(sock, "RETR #{number}", "+OK #{PopByteHarness.logical_bytes(lines).bytesize} octets", lines, fault_kind: :retr, number: number)
        else
          write_status(sock, "-ERR command not recognized: #{command}")
        end
      end
    rescue Errno::EPIPE, Errno::ECONNRESET, IOError
      # Client went away; end this connection.
    end

    def write_status(sock, status)
      write_segmented(sock, status.split(" ").first, "#{status}\r\n".b)
    end

    # Write a complete response byte string using the configured segment
    # schedule and record the exact wire span consumed by this response.
    def write_segmented(sock, command_name, wire, truncated: false)
      PopByteHarness.segments(wire, @profile).each do |segment|
        sock.write(segment)
      end
      record_response(command_name, wire, truncated: truncated)
    end

    def fault_matches?(fault_spec, fault_kind, number)
      return false unless fault_spec
      return false unless fault_spec[:on] == fault_kind
      fault_spec[:number].nil? || fault_spec[:number] == number
    end

    # Send a TOP/RETR multiline response, optionally aborting it after a
    # fixed prefix of logical lines and dropping the connection before the
    # terminator, to emulate an ordinary transport failure.
    def respond_message(sock, command_name, status_line, lines, fault_kind:, number:)
      fault_spec = @fault
      if fault_matches?(fault_spec, fault_kind, number)
        prefix_count = fault_spec[:prefix_lines] || FAULT_PREFIX_LINE_COUNT
        prefix_lines = lines.first(prefix_count)
        prefix_wire = "#{status_line}\r\n".b +
                      PopByteHarness.message_payload(prefix_lines).sub(/\.\r\n\z/, "")
        write_segmented(sock, command_name, prefix_wire, truncated: true)
        @mutex.synchronize { @fault_fired = true }
        # Ordinary transport abort: the response ends without the POP3
        # terminator and the connection is torn down.
        sock.close
        return
      end

      wire = "#{status_line}\r\n".b + PopByteHarness.message_payload(lines)
      write_segmented(sock, command_name, wire)
    end
  end
end
