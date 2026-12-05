require 'common'

class TestUploadDeliveryReceipt < Net::SCP::TestCase
  class Receipt
    attr_reader :progress, :channel_bytes, :snapshots, :facts, :error, :final_ack_names
    attr_accessor :channel, :caller, :close_origin

    def initialize
      @progress = []
      @channel_bytes = []
      @facts = {}
      @snapshots = {}
      @final_ack_names = []
      @caller = :not_returned
    end

    def record(fact, value = true)
      @facts[fact] = value
    end

    def record_progress(name, sent, total)
      @progress << [name, sent, total]
      # In #send_data_state the callback runs before the chunk reaches the channel.
      snapshots[:progress_100] ||= snapshot if sent == total
    end

    def record_final_ack(name)
      record(:final_ack)
      final_ack_names << name
      snapshots[:final_ack] = snapshot
    end

    def record_eof
      record(:remote_eof)
      snapshots[:remote_eof] = snapshot
    end

    def record_close
      record(:remote_close)
      # do_close runs for a remote CHANNEL_CLOSE; note whether our own close had already gone out.
      @close_origin = channel.local_closed? ? :remote_after_local_close : :remote
      snapshots[:remote_close] = snapshot
    end

    def record_exit_status(status)
      record(:exit_status, status)
    end

    def record_caller(result, error = nil)
      @caller = result
      @error = error
      snapshots[:caller] = snapshot
    end

    def final_ack?
      facts[:final_ack] == true
    end

    def received_payload_bytes
      chunks = channel_bytes.reject { |chunk| chunk == "\0" }
      chunks.shift if chunks.first && chunks.first.start_with?("C")
      chunks.sum(&:bytesize)
    end

    def delivery_eligible_at?(snap)
      snap[:final_ack] == true && snap[:remote_eof] == true && snap[:remote_close] == true &&
        snap[:exit_status] == 0 && snap[:caller] == :returned && snap[:active] == false
    end

    def delivery_eligible?
      delivery_eligible_at?(snapshot)
    end

    def snapshot
      {
        progress_100: progress.any? { |(_, sent, total)| sent == total },
        received_chunks: channel_bytes.map(&:bytesize),
        received_payload_bytes: received_payload_bytes,
        final_ack: final_ack?,
        remote_eof: facts[:remote_eof] == true,
        remote_close: facts[:remote_close] == true,
        exit_status: facts[:exit_status],
        caller: caller,
        active: channel ? channel.active? : nil,
        local_closed: channel ? channel.local_closed? : nil,
        remote_closed: channel ? channel.remote_closed? : nil
      }
    end
  end

  def watch(scp_instance, channel, receipt)
    receipt.channel = channel
    channel.singleton_class.prepend(Module.new do
      define_method(:send_data) do |data|
        receipt.channel_bytes << data.dup
        super(data)
      end

      define_method(:do_eof) do
        receipt.record_eof
        super()
      end

      define_method(:do_close) do
        receipt.record_close
        super()
      end

      define_method(:do_request) do |request, want_reply, data|
        receipt.record_exit_status(data.to_s.unpack1("N")) if request == "exit-status"
        super(request, want_reply, data)
      end
    end)

    scp_instance.singleton_class.prepend(Module.new do
      define_method(:await_response_state) do |ch|
        awaiting_final_ack = ch[:state] == :await_response && ch[:next] == :next_item &&
          ch[:sent] == ch[:size]
        super(ch)
        # Only the 0-byte that answers the final 0-byte after all announced bytes counts.
        receipt.record_final_ack(ch[:name]) if awaiting_final_ack && ch[:state] != :await_response
      end
      private :await_response_state
    end)
    receipt
  end

  def test_final_ack_then_remote_close_is_the_only_delivery_evidence
    receipt = Receipt.new
    expect_scp_session "-t /path/to/acked.txt" do |channel|
      channel.gets_ok
      channel.sends_data "C0640 3 acked.txt\n"
      channel.gets_ok
      channel.sends_data "abc".b
      channel.sends_ok
      channel.gets_ok
    end

    assert_scripted do
      channel = scp.upload(StringIO.new("abc"), "/path/to/acked.txt") do |_ch, name, sent, total|
        receipt.record_progress(name, sent, total)
      end
      watch(scp, channel, receipt)
      channel.wait
      receipt.record_caller(:returned)
      receipt.snapshots[:final] = receipt.snapshot
    end

    assert_equal [["/path/to/acked.txt", 0, 3], ["/path/to/acked.txt", 3, 3]], receipt.progress
    hundred = receipt.snapshots[:progress_100]
    assert hundred[:progress_100]
    assert_equal 0, hundred[:received_payload_bytes], "100% progress must not claim the payload reached the channel"
    assert_equal [18], hundred[:received_chunks], "only the C directive had reached the channel at 100%"
    refute hundred[:final_ack]
    refute receipt.delivery_eligible_at?(hundred), "100% progress is not delivery evidence"

    ack = receipt.snapshots[:final_ack]
    assert_equal ["/path/to/acked.txt"], receipt.final_ack_names, "the ack belongs to the announced file"
    assert ack[:final_ack]
    assert_equal 3, ack[:received_payload_bytes]
    refute ack[:remote_eof]
    refute ack[:remote_close]
    refute ack[:local_closed], "the library has not sent EOF yet"
    refute receipt.delivery_eligible_at?(ack), "a final ack without the end of the read is not enough"

    eof = receipt.snapshots[:remote_eof]
    assert eof[:remote_eof]
    refute eof[:remote_close]
    assert_equal 0, eof[:exit_status]
    refute receipt.delivery_eligible_at?(eof), "peer EOF is only the start of the end"

    close = receipt.snapshots[:remote_close]
    assert close[:remote_close]
    assert_equal :remote, receipt.close_origin, "the peer, not the caller, closed the channel first"
    refute close[:caller] == :returned
    assert close[:remote_closed]
    refute close[:local_closed], "the caller still has not closed its side"
    refute receipt.delivery_eligible_at?(close), "the caller has not returned yet"

    final = receipt.snapshots[:final]
    assert_equal :returned, final[:caller]
    assert final[:final_ack]
    assert_equal 0, final[:exit_status]
    refute final[:active]
    assert final[:remote_closed]
    assert final[:local_closed]
    assert receipt.delivery_eligible?
    assert_equal [18, 3, 1], final[:received_chunks], "channel received the C directive, payload, then final 0-byte"
    refute receipt.error
  end

  def test_remote_close_before_final_ack_is_not_delivery
    receipt = Receipt.new
    story do |session|
      channel = session.opens_channel
      channel.sends_exec "scp -t /path/to/closed.txt"
      channel.gets_ok
      channel.sends_data "C0640 3 closed.txt\n"
      channel.gets_ok
      channel.sends_data "abc".b
      channel.sends_ok
      channel.gets_exit_status(0)
      channel.gets_eof
      channel.gets_close
      channel.sends_close
    end

    assert_scripted do
      channel = scp.upload(StringIO.new("abc"), "/path/to/closed.txt") do |_ch, name, sent, total|
        receipt.record_progress(name, sent, total)
      end
      watch(scp, channel, receipt)
      begin
        channel.wait
        receipt.record_caller(:returned)
      rescue Net::SCP::Error => e
        receipt.record_caller(:raised, e)
      end
      receipt.snapshots[:final] = receipt.snapshot
      connection.process(0)
    end

    assert_equal [["/path/to/closed.txt", 0, 3], ["/path/to/closed.txt", 3, 3]], receipt.progress
    hundred = receipt.snapshots[:progress_100]
    assert hundred[:progress_100]
    assert_equal 0, hundred[:received_payload_bytes]
    assert_equal [19], hundred[:received_chunks], "the 19-byte C directive was all that had reached the channel"
    assert_nil hundred[:exit_status]
    refute receipt.final_ack?
    refute receipt.delivery_eligible_at?(hundred), "100% progress is not delivery evidence"

    caller = receipt.snapshots[:caller]
    assert_equal :raised, caller[:caller]
    assert_equal "SCP did not finish successfully (channel closed before end of transmission)", receipt.error.message
    assert_empty receipt.final_ack_names, "no final ack ever arrived for this file"
    assert_equal 3, caller[:received_payload_bytes], "the payload bytes did reach the channel"
    assert_equal 0, caller[:exit_status]
    assert caller[:remote_eof]
    assert caller[:remote_close]
    assert_equal :remote, receipt.close_origin
    assert caller[:remote_closed]
    refute caller[:local_closed], "only the remote side has closed when the caller sees the failure"
    assert caller[:active]
    refute receipt.delivery_eligible_at?(caller), "a peer close without the final ack is not delivery evidence"
  end

  def test_ordinary_progress_callback_still_reports_chunks
    prepare_file("/path/to/local.txt", "a" * 6000)
    expect_scp_session "-t /path/to/remote.txt" do |channel|
      channel.gets_ok
      channel.sends_data "C0666 6000 local.txt\n"
      channel.gets_ok
      channel.sends_data "a" * 3000
      channel.sends_data "a" * 3000
      channel.sends_ok
      channel.gets_ok
    end

    calls = []
    assert_scripted do
      scp.upload!("/path/to/local.txt", "/path/to/remote.txt", chunk_size: 3000) do |_ch, name, sent, total|
        calls << [name, sent, total]
      end
    end

    assert_equal [
      ["/path/to/local.txt", 0, 6000],
      ["/path/to/local.txt", 3000, 6000],
      ["/path/to/local.txt", 6000, 6000]
    ], calls
  end
end
