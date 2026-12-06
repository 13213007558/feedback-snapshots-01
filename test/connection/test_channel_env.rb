require_relative '../common'
require 'net/ssh/connection/session'

module Connection
  # Exercises environment delivery that is bound to a channel at open time.
  # The fake transport records every outbound packet and lets the test decide
  # when server confirmations (and other replies) come back, so two channels
  # can be confirmed in the opposite order they were requested.
  class TestChannelEnv < NetSSHTest
    include Net::SSH::Connection::Constants

    def setup
      @saved_env = ENV.to_h
      ENV['NET_SSH_REGISTERED'] = 'local-value'
      ENV['NET_SSH_OTHER'] = 'other-local'
    end

    def teardown
      ENV.replace(@saved_env)
    end

    def test_session_channel_receives_pattern_and_explicit_env_on_confirmation
      open_two_channels
      # Confirm in the opposite order they were opened: background (local 1) first.
      confirm(local: 1, remote: 100)
      confirm(local: 0, remote: 200)

      assert_equal [%w[NET_SSH_REGISTERED local-value], %w[EXPLICIT explicit-value]],
                   env_on(remote_channel: 200)
      assert_equal [], env_on(remote_channel: 100), 'background channel gets no env'
    end

    def test_explicit_set_env_overrides_pattern_matched_value_in_predictable_order
      ENV['BOTH'] = 'from-local'
      session_options = { send_env: [/^BOTH$/], set_env: { 'BOTH' => 'from-config' } }
      build_session(session_options)
      session.open_channel { |ch| confirmed << ch.remote_id }
      confirm(local: 0, remote: 7)

      assert_equal [%w[BOTH from-local], %w[BOTH from-config]], env_pairs(remote_channel: 7)
    end

    def test_background_channel_never_receives_registered_env_but_keeps_its_requests
      open_two_channels
      confirm(local: 0, remote: 200)
      confirm(local: 1, remote: 100)

      assert_equal [], env_on(remote_channel: 100), 'background channel must not get env'

      background = session.channels[1]
      background.exec('background-job')
      request = sent.reverse.find { |packet| packet.type == CHANNEL_REQUEST && packet[:request] == 'exec' }
      assert_equal 100, request[:local_id]
      assert_equal 'background-job', request[:request_data].read_string
    end

    def test_session_channel_can_opt_out_of_env
      build_session
      session.open_channel(env: false) { |ch| confirmed << ch.remote_id }
      confirm(local: 0, remote: 9)

      assert_equal [], env_on(remote_channel: 9)
      assert_equal [9], confirmed
    end

    def test_non_session_channel_can_be_opted_into_env
      build_session
      session.open_channel('direct-tcpip', env: true) { |ch| confirmed << ch.remote_id }
      confirm(local: 0, remote: 11)

      assert_equal [%w[NET_SSH_REGISTERED local-value], %w[EXPLICIT explicit-value]],
                   env_on(remote_channel: 11)
    end

    def test_each_channels_confirm_callback_runs_with_that_channel
      open_two_channels
      confirm(local: 1, remote: 100)
      confirm(local: 0, remote: 200)

      assert_equal [100, 200], confirmed
      assert_equal [session.channels[1], session.channels[0]], confirmed_channels
    end

    def test_late_confirmation_after_channel_close_sends_no_env
      open_two_channels

      session.channels[0].close
      confirm(local: 1, remote: 100)
      confirm(local: 0, remote: 200)

      assert_equal [100], confirmed, 'the closed channel callback must not run'
      assert_equal [], env_on(remote_channel: 200), 'a closed channel never receives env'
      assert_equal [], env_on(remote_channel: 100), 'background channel never receives env either'

      process_passes(1)
      close = sent.find { |packet| packet.type == CHANNEL_CLOSE && packet[:local_id] == 200 }
      assert close, 'the late confirmation still lets the close handshake be exchanged'
    end

    def test_interleaved_want_reply_requests_are_handled_per_channel
      open_two_channels
      confirm(local: 1, remote: 100)
      confirm(local: 0, remote: 200)
      sent.clear

      interactive = session.channels[0]
      background = session.channels[1]

      interactive.exec('foreground') { |_ch, success| replies << [:interactive, success] }
      background.exec('background-job') { |_ch, success| replies << [:background, success] }
      interactive.exec('second') { |_ch, success| replies << [:interactive_second, success] }

      # Incoming replies name our local channel id in their first long.
      transport.return(CHANNEL_SUCCESS, :long, 0)
      transport.return(CHANNEL_FAILURE, :long, 1)
      transport.return(CHANNEL_SUCCESS, :long, 0)
      process_once

      assert_equal [[:interactive, true], [:background, false], [:interactive_second, true]], replies
    end

    def test_opening_a_new_channel_inside_a_confirm_callback_is_decision_of_the_session
      opened = []
      build_session
      session.open_channel do |ch|
        opened << ch.remote_id
        session.open_channel { |child| opened << child.remote_id }
      end

      confirm(local: 0, remote: 300)
      assert_equal [300], opened
      assert_equal [0, 1], session.channels.keys.sort

      confirm(local: 1, remote: 301)
      assert_equal [300, 301], opened
      assert_equal [%w[NET_SSH_REGISTERED local-value], %w[EXPLICIT explicit-value]],
                   env_on(remote_channel: 301)
    end

    def test_preopened_spare_session_channel_is_still_bound_to_registered_env
      build_session(default_options.merge(preopen_channels: true))
      session.open_channel { |ch| confirmed << ch.remote_id }
      process_passes(2)

      # The spare (local 1) is confirmed by the server before it is handed out.
      transport.return(CHANNEL_OPEN_CONFIRMATION, :long, 1, :long, 42, :long, 0x20000, :long, 0x8000)
      process_passes(2)

      handed = session.open_channel { |ch| confirmed << ch.remote_id }
      assert_equal 'session', handed.type
      assert handed.env_forwarding, 'a spare session channel keeps env delivery'
      process_passes(2)

      assert_equal [42], confirmed
      assert_equal [%w[NET_SSH_REGISTERED local-value], %w[EXPLICIT explicit-value]],
                   env_on(remote_channel: 42)
    end

    private

    attr_reader :transport, :session, :sent

    def confirmed
      @confirmed ||= []
    end

    def confirmed_channels
      @confirmed_channels ||= []
    end

    def replies
      @replies ||= []
    end

    def default_options
      { send_env: [/^NET_SSH_REGISTERED$/, 'MISSING_VAR'], set_env: { 'EXPLICIT' => 'explicit-value' } }
    end

    def build_session(options = default_options)
      @transport = RecordingTransport.new
      @sent = @transport.sent
      @session = Net::SSH::Connection::Session.new(@transport, options)
    end

    def session
      @session || build_session
    end

    # Interactive session channel 0 and a background (non-session) channel 1.
    def open_two_channels
      build_session unless @session
      session.open_channel { |ch| track_confirm(ch) }
      session.open_channel('direct-tcpip', env: false) { |ch| track_confirm(ch) }
      process_once
    end

    def track_confirm(channel)
      confirmed << channel.remote_id
      confirmed_channels << channel
    end

    def confirm(local:, remote:)
      transport.return(CHANNEL_OPEN_CONFIRMATION, :long, local, :long, remote,
                       :long, 0x20000, :long, 0x8000)
      process_once
    end

    def process_once
      IO.stubs(:select).returns([[], [], []])
      # Keep preprocessing until every packet already queued by the fake server
      # has been dispatched, with a hard cap so a misrouted message can't loop.
      10.times do
        break if transport.queue.empty?

        iterations = 0
        session.process { (iterations += 1) <= 1 }
      end
    end

    # Runs exactly +count+ event-loop iterations even when no packet is queued,
    # so spare-channel bookkeeping (which happens between packets) gets a turn.
    def process_passes(count)
      IO.stubs(:select).returns([[], [], []])
      iterations = 0
      session.process { (iterations += 1) <= count }
    end

    def env_pairs(remote_channel:)
      sent.select { |packet| env_request?(packet, remote_channel) }.map do |packet|
        data = packet[:request_data]
        [data.read_string, data.read_string]
      end
    end

    def env_on(remote_channel:)
      env_pairs(remote_channel: remote_channel)
    end

    # Outbound CHANNEL_REQUEST names the recipient: the server-assigned
    # (remote) channel id, which the Packet parser exposes as :local_id.
    def env_request?(packet, remote_channel)
      packet.type == CHANNEL_REQUEST && packet[:local_id] == remote_channel && packet[:request] == 'env'
    end

    class RecordingTransport
      attr_reader :sent, :queue

      def initialize
        @sent = []
        @queue = []
      end

      def logger
        nil
      end

      def socket
        @socket ||= Object.new.extend(Net::SSH::Transport::PacketStream)
      end

      def enqueue_message(message)
        @sent << Net::SSH::Packet.new(Net::SSH::Buffer.new(message.to_s))
      end
      alias send_message enqueue_message

      def poll_message
        @queue.shift
      end

      def rekey_as_needed; end

      def return(*args)
        @queue << P(:byte, *args)
      end

      def closed?
        false
      end
    end
  end
end
