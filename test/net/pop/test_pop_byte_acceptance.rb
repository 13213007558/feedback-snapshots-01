# frozen_string_literal: true

# Byte-level compatibility acceptance for the three Net::POP read paths:
#
#   1. Net::POPMail#pop without a block  -> whole-string accumulation
#      (POP3Command#retr + InternetMessageIO#each_message_chunk)
#   2. Net::POPMail#pop with a block       -> business receives chunks
#   3. Net::POPMail#top / #header         -> header preview (POP3Command#top)
#
# A scripted local POP3 endpoint (test/lib/pop_byte_harness.rb) sends the
# same deterministic message -- blank lines, a lone dot line and
# dot-prefixed body lines -- through every segmentation schedule in
# PopByteHarness::SEGMENT_PROFILES. After the first message the next
# command fetches a second, recognizable message, proving that each read
# consumes exactly one message range and never touches the following
# response. A second group of tests aborts a response mid-stream with a
# transport failure and asserts the business result is distinguishable
# from a complete read.
#
# Run:
#   rake test
# or directly (Ruby with test-unit available):
#   ruby -Ilib test/net/pop/test_pop_byte_acceptance.rb

require "test/unit"
require "net/pop"
require_relative "../../lib/pop_byte_harness"

class TestPopByteAcceptance < Test::Unit::TestCase
  PREVIEW_LINES = PopByteHarness::PREVIEW_BODY_LINES
  FULL_FETCH_TAIL = ["RETR 1", "RETR 2"].freeze
  PREVIEW_FETCH_TAIL = ["TOP 1 #{PREVIEW_LINES}", "TOP 1 0", "RETR 2"].freeze

  # The fixture must actually contain every protocol edge case the suite
  # claims to cover; otherwise the matrix would pass vacuously.
  def test_fixture_carries_blank_lines_and_dot_escaping_shapes
    message = PopByteHarness::CANONICAL_MESSAGE
    assert_include message, "\r\n\r\n".b, "blank separator/body lines"
    assert_include message, ".leading-dot-line-#{PopByteHarness::MESSAGE_MARKER}".b
    assert_include message, "..double-dot-line-#{PopByteHarness::MESSAGE_MARKER}".b
    assert_include message, "\r\n.\r\n".b, "lone dot body line"

    wire = PopByteHarness.message_payload(PopByteHarness.all_lines(1))
    assert_include wire, "..leading-dot-line-".b, "single leading dot must be stuffed"
    assert_include wire, "...double-dot-line-".b, "two leading dots must gain one prefix dot"
    assert_include wire, "\r\n..\r\n".b, "lone dot must be stuffed to two dots"
    assert wire.end_with?(".#{13.chr}#{10.chr}".b), "message must end with the POP terminator"
  end

  # One real POP session per path x segmentation profile. Every generated
  # method runs the same shared scenario so the three entries are compared
  # against the identical byte oracle.
  PopByteHarness::SEGMENT_PROFILES.each do |profile|
    define_method("test_accumulate_whole_string_#{profile}") do
      run_read_path_scenario(:accumulate, profile)
    end

    define_method("test_block_chunks_#{profile}") do
      run_read_path_scenario(:blocks, profile)
    end

    define_method("test_top_preview_#{profile}") do
      run_read_path_scenario(:preview, profile)
    end

    define_method("test_aborted_retr_block_is_partial_then_eof_#{profile}") do
      run_truncated_retr_block_scenario(profile)
    end

    define_method("test_aborted_retr_accumulate_raises_#{profile}") do
      run_truncated_retr_accumulate_scenario(profile)
    end
  end

  # Flagship integrated check: all three entries are exercised against the
  # SAME connection and the SAME segmented stream, then the next item is
  # fetched. Bytes, consumed command range and connection state are checked
  # together.
  def test_three_paths_share_one_connection_and_keep_next_item_boundary
    profile = :seeded57418
    harness_ref = nil
    with_pop_session(profile: profile) do |harness, pop|
      harness_ref = harness
      mails = pop.mails
      first = mails[0]
      second = mails[1]

      accumulated = first.pop
      assert_equal PopByteHarness::CANONICAL_MESSAGE, accumulated.b

      chunks = []
      assert_nil first.pop { |chunk| chunks << chunk }
      assert_equal PopByteHarness.decoded_chunks(1), chunks
      assert_equal PopByteHarness::CANONICAL_MESSAGE, chunks.join.b

      preview = first.top(PREVIEW_LINES)
      expected_preview = PopByteHarness.logical_bytes(
        PopByteHarness.top_lines(1, PREVIEW_LINES))
      assert_equal expected_preview, preview.b
      # The preview is exactly a byte prefix of the full message.
      assert_equal expected_preview,
                   PopByteHarness::CANONICAL_MESSAGE.byteslice(0, expected_preview.bytesize)

      header = first.header
      expected_header = PopByteHarness.logical_bytes(PopByteHarness.top_lines(1, 0))
      assert_equal expected_header, header.b

      # The next command's recognizable content must be intact after the
      # repeated RETR/TOP reads of message 1.
      follow_up = second.pop
      assert_equal PopByteHarness::SECOND_MESSAGE, follow_up.b
      assert_include follow_up.b, PopByteHarness::NEXT_MARKER.b

      assert_session_live(pop, harness, profile)
    end

    assert_command_tail(harness_ref,
                        ["RETR 1", "RETR 1", "TOP 1 #{PREVIEW_LINES}", "TOP 1 0", "RETR 2", "QUIT"],
                        profile)
    assert_thread_finished(harness_ref, profile)
  end

  # TOP abort through the real POPMail#top accumulation entry.
  def test_aborted_top_preview_raises_transport_error
    profile = :fixed7
    harness_ref = nil
    with_pop_session(profile: profile,
                     fault: { on: :top, prefix_lines: PopByteHarness::FAULT_PREFIX_LINE_COUNT }) do |harness, pop|
      harness_ref = harness
      pop.mails
      error = assert_raise(EOFError) do
        pop.mails[0].top(PREVIEW_LINES)
      end
      assert_kind_of IOError, error
      assert harness.fault_fired
    end
    # The poisoned command state must still allow clean session teardown.
    assert_thread_finished(harness_ref, profile)
  end

  # TOP abort driven through the real POP3Command#top block entry: the
  # business block receives only the decoded prefix before EOF.
  def test_aborted_top_block_delivery_is_a_strict_prefix
    profile = :byte
    harness_ref = nil
    with_pop_session(profile: profile,
                     fault: { on: :top, prefix_lines: PopByteHarness::FAULT_PREFIX_LINE_COUNT }) do |harness, pop|
      harness_ref = harness
      pop.mails
      command = pop.instance_variable_get(:@command)
      chunks = []
      assert_raise(EOFError) do
        command.top(1, PREVIEW_LINES) { |chunk| chunks << chunk }
      end
      joined = chunks.join.b
      full_top = PopByteHarness.logical_bytes(PopByteHarness.top_lines(1, PREVIEW_LINES))
      assert_operator chunks.size, :>, 0
      assert_equal PopByteHarness.decoded_chunks(1).first(PopByteHarness::FAULT_PREFIX_LINE_COUNT), chunks
      assert_equal full_top.byteslice(0, joined.bytesize), joined
      assert full_top.start_with?(joined)
      assert_operator joined.bytesize, :<, full_top.bytesize
      assert harness.fault_fired
    end
    assert_thread_finished(harness_ref, profile)
  end

  # Explicit control: under the same segmentation schedule a complete read
  # returns the full oracle bytes, while an aborted read raises instead of
  # returning a partial/full string.
  def test_complete_read_is_observably_different_from_aborted_read
    profile = :fixed3

    with_pop_session(profile: profile) do |_harness, pop|
      pop.mails
      complete = pop.mails[0].pop
      assert_equal PopByteHarness::CANONICAL_MESSAGE, complete.b
      assert_equal PopByteHarness::CANONICAL_MESSAGE.bytesize, complete.bytesize
    end

    with_pop_session(profile: profile,
                     fault: { on: :retr, prefix_lines: PopByteHarness::FAULT_PREFIX_LINE_COUNT }) do |_harness, pop|
      pop.mails
      assert_raise(EOFError) { pop.mails[0].pop }
    end
  end

  private

  def with_pop_session(profile:, fault: nil)
    harness = PopByteHarness::Server.start(profile: profile, fault: fault)
    pop = Net::POP3.new(PopByteHarness::HOST, harness.port)
    pop.read_timeout = 15
    begin
      pop.start(PopByteHarness::USER, PopByteHarness::PASSWORD)
      yield harness, pop
    ensure
      if pop.started?
        begin
          pop.finish
        rescue IOError
          # Authentication/start failure already closed the socket in
          # Net::POP3#do_start; nothing more to finish.
        end
      end
      harness.shutdown
    end
  end

  def run_read_path_scenario(path, profile)
    harness_ref = nil
    with_pop_session(profile: profile) do |harness, pop|
      harness_ref = harness
      mails = pop.mails
      assert_equal 2, mails.size, "[#{profile}] LIST must expose two messages"
      first = mails[0]
      second = mails[1]

      case path
      when :accumulate
        received = first.pop
        assert_equal PopByteHarness::CANONICAL_MESSAGE, received.b,
                     "[#{profile}] accumulated RETR bytes differ from oracle"
        assert_buffer_ends_at_terminator(pop, profile)

        follow_up = second.pop
        assert_equal PopByteHarness::SECOND_MESSAGE, follow_up.b,
                     "[#{profile}] command after RETR 1 must return message 2 intact"
      when :blocks
        chunks = []
        returned = first.pop { |chunk| chunks << chunk }
        assert_nil returned, "[#{profile}] block form of POPMail#pop returns nil"
        assert_equal PopByteHarness.decoded_chunks(1), chunks,
                     "[#{profile}] delivered chunk sequence differs"
        assert_equal PopByteHarness::CANONICAL_MESSAGE, chunks.join.b,
                     "[#{profile}] joined chunks differ from oracle"
        assert_buffer_ends_at_terminator(pop, profile)

        next_chunks = []
        second.pop { |chunk| next_chunks << chunk }
        assert_equal PopByteHarness.decoded_chunks(2), next_chunks,
                     "[#{profile}] second-message chunks differ"
        assert_equal PopByteHarness::SECOND_MESSAGE, next_chunks.join.b,
                     "[#{profile}] block follow-up content mismatch"
      when :preview
        preview = first.top(PREVIEW_LINES)
        expected_preview = PopByteHarness.logical_bytes(
          PopByteHarness.top_lines(1, PREVIEW_LINES))
        assert_equal expected_preview, preview.b,
                     "[#{profile}] TOP preview bytes differ from oracle"
        assert_include preview.b, ".leading-dot-line-#{PopByteHarness::MESSAGE_MARKER}".b,
                       "[#{profile}] TOP must unescape dot-prefixed preview lines"
        assert_buffer_ends_at_terminator(pop, profile)

        header = first.header
        expected_header = PopByteHarness.logical_bytes(PopByteHarness.top_lines(1, 0))
        assert_equal expected_header, header.b,
                     "[#{profile}] header-only TOP bytes differ from oracle"
        assert_include header.b, "Subject: Byte-level POP acceptance".b
        assert !header.b.include?("归档正文第一行".b),
               "[#{profile}] TOP 0 must not include body lines"
        assert_buffer_ends_at_terminator(pop, profile)

        follow_up = second.pop
        assert_equal PopByteHarness::SECOND_MESSAGE, follow_up.b,
                     "[#{profile}] preview path consumed or shifted the next response"
      else
        raise ArgumentError, "unknown path #{path}"
      end

      assert_session_live(pop, harness, profile)
    end

    expected_tail = path == :preview ? PREVIEW_FETCH_TAIL : FULL_FETCH_TAIL
    assert_command_tail(harness_ref, expected_tail + ["QUIT"], profile)
    assert_response_spans(harness_ref, path, profile)
    assert_thread_finished(harness_ref, profile)
  end

  def run_truncated_retr_block_scenario(profile)
    harness_ref = nil
    with_pop_session(profile: profile,
                     fault: { on: :retr, prefix_lines: PopByteHarness::FAULT_PREFIX_LINE_COUNT }) do |harness, pop|
      harness_ref = harness
      pop.mails
      chunks = []
      error = assert_raise(EOFError) do
        pop.mails[0].pop { |chunk| chunks << chunk }
      end
      assert_kind_of IOError, error
      expected_prefix_chunks = PopByteHarness.decoded_chunks(1)
                                               .first(PopByteHarness::FAULT_PREFIX_LINE_COUNT)
      assert_equal expected_prefix_chunks, chunks,
                   "[#{profile}] partial block bytes must equal the delivered line prefix"
      partial = chunks.join.b
      expected_prefix_bytes = PopByteHarness.logical_bytes(
        PopByteHarness.all_lines(1).first(PopByteHarness::FAULT_PREFIX_LINE_COUNT))
      assert_equal expected_prefix_bytes, partial,
                   "[#{profile}] partial accumulated bytes mismatch"
      assert PopByteHarness::CANONICAL_MESSAGE.start_with?(partial),
             "[#{profile}] partial output must be a prefix of the full message"
      assert_operator partial.bytesize, :<, PopByteHarness::CANONICAL_MESSAGE.bytesize,
                      "[#{profile}] aborted read must be shorter than the complete message"
      assert !partial.include?("tail body line #{PopByteHarness::MESSAGE_MARKER}".b),
             "[#{profile}] aborted read must not contain the unread tail"
      assert harness.fault_fired, "[#{profile}] server did not report the fault script"
    end
    assert_thread_finished(harness_ref, profile)
  end

  def run_truncated_retr_accumulate_scenario(profile)
    harness_ref = nil
    with_pop_session(profile: profile,
                     fault: { on: :retr, prefix_lines: 6 }) do |harness, pop|
      harness_ref = harness
      pop.mails
      # The accumulation entry has no partial string to return: the
      # transport error must propagate instead of yielding a fake full mail.
      error = assert_raise(EOFError) { pop.mails[0].pop }
      assert_kind_of IOError, error
      assert !error.is_a?(Net::POPError),
             "[#{profile}] transport truncation is not a POP -ERR response"
      assert harness.fault_fired
    end
    assert_thread_finished(harness_ref, profile)
  end

  def assert_session_live(pop, harness, profile)
    assert pop.started?, "[#{profile}] POP session must remain started after the read"
    command = pop.instance_variable_get(:@command)
    assert command, "[#{profile}] POP command wrapper missing"
    assert !command.socket.closed?, "[#{profile}] client socket must stay open for the next command"
    assert harness.alive?, "[#{profile}] server connection thread must still be serving"
  end

  # White-box boundary check: after the message terminator is consumed the
  # buffered reader must not retain any bytes belonging to the message.
  def assert_buffer_ends_at_terminator(pop, profile)
    io = pop.instance_variable_get(:@command).socket
    rbuf = io.instance_variable_get(:@rbuf)
    offset = io.instance_variable_get(:@rbuf_offset) || 0
    remaining = rbuf.byteslice(offset, rbuf.bytesize - offset) || "".b
    assert_equal "".b, remaining,
                 "[#{profile}] reader retained bytes after the message terminator: #{remaining.inspect}"
  end

  # Server-side range evidence: each fetch response spans exactly the status
  # line plus the dot-stuffed message payload ending at the terminator.
  def assert_response_spans(harness, path, profile)
    spans = harness.responses.each_with_object({}) do |response, table|
      table[response[:command]] = response[:wire_bytes]
    end

    case path
    when :accumulate, :blocks
      assert_equal expected_retr_span(1), spans["RETR 1"],
                   "[#{profile}] RETR 1 wire span must cover one message range"
      assert_equal expected_retr_span(2), spans["RETR 2"],
                   "[#{profile}] follow-up RETR 2 wire span mismatch"
    when :preview
      assert_equal expected_top_span(1, PREVIEW_LINES), spans["TOP 1 #{PREVIEW_LINES}"],
                   "[#{profile}] TOP preview wire span mismatch"
      assert_equal expected_top_span(1, 0), spans["TOP 1 0"],
                   "[#{profile}] TOP header wire span mismatch"
      assert_equal expected_retr_span(2), spans["RETR 2"],
                   "[#{profile}] preview must leave the next RETR range intact"
    end
  end

  def expected_retr_span(number)
    lines = PopByteHarness.all_lines(number)
    status = "+OK #{PopByteHarness.logical_bytes(lines).bytesize} octets\r\n".b
    (status + PopByteHarness.message_payload(lines)).bytesize
  end

  def expected_top_span(number, body_line_count)
    lines = PopByteHarness.top_lines(number, body_line_count)
    status = "+OK top of message #{number}\r\n".b
    (status + PopByteHarness.message_payload(lines)).bytesize
  end

  def assert_command_tail(harness, expected_tail, profile)
    log = harness.command_log
    actual_tail = log.last(expected_tail.size)
    assert_equal expected_tail, actual_tail,
                 "[#{profile}] command consumption range mismatch\n" \
                 "  expected tail: #{expected_tail.inspect}\n" \
                 "  actual log:   #{log.inspect}"
  end

  def assert_thread_finished(harness, profile)
    assert !harness.alive?, "[#{profile}] server thread should finish after session teardown"
  end
end
