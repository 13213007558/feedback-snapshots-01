#!/usr/bin/env ruby
# frozen_string_literal: true

# Acceptance harness for the optional Net::SFTP::AttributePolicy.
#
# It drives a REAL Net::SFTP::Session -- real SFTP packet framing, real
# per-version attribute encoding, and the real request/response event loop --
# against an in-process recording fake SFTP peer built on a minimal SSH
# channel double. The fake peer decodes every FXP_SETSTAT/FXP_FSETSTAT it
# receives with the negotiated protocol version's own Attributes class and
# preserves the received operations as evidence:
#
#   acceptance/artifacts/received-operations.jsonl  (one JSON op per line)
#   acceptance/artifacts/acceptance-report.json      (per-version codec +
#                                                     business approval results)
#
# The headline acceptance sequence runs separately for SFTP protocol v4 and v6:
#   1. a passing time update by path   (sftp.setstat!)
#   2. a passing time update by handle (sftp.open! + sftp.fsetstat! + close!)
#   3. one request carrying an unapproved owner/permission attribute together
#      with an allowed time field -> AttributePolicyRejected, and the fake
#      server receives zero attribute operations for that attempt
# plus capability-vs-approval probes (unsupported version field, combined
# unsupported + unapproved request) and an explicitly approved change.
#
# Run from the repository root with the task Ruby environment:
#
#   sh .feedback/ruby-env.sh ruby -Ilib acceptance/attribute_policy_acceptance.rb
#
# Exits 0 when every acceptance check passes, 1 otherwise.

require "json"
require "logger"
require "fileutils"
require "time"

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__)) unless $LOADED_FEATURES.grep(/net\/sftp\.rb/).any?
require "net/sftp"
require "net/sftp/version"

module AttributePolicyAcceptance
  include Net::SFTP::Constants::PacketTypes

  ROOT = File.expand_path("..", __dir__)
  ARTIFACT_DIR = File.join(ROOT, "acceptance", "artifacts")
  REPORT_PATH = File.join(ARTIFACT_DIR, "acceptance-report.json")
  OPERATIONS_PATH = File.join(ARTIFACT_DIR, "received-operations.jsonl")

  T_PATH_ATIME = 1_700_000_000
  T_PATH_MTIME = 1_700_000_060
  T_HANDLE_ATIME = 1_700_000_100
  T_HANDLE_MTIME = 1_700_000_200
  T_MIXED_MTIME = 1_700_000_300
  T_APPROVED_MTIME = 1_700_000_400

  # Minimal SSH channel stand-in. It records every SFTP frame the client sends
  # and lets the peer inject server frames through the same on_data/on_process
  # callbacks a real Net::SSH channel uses.
  class RecordingChannel
    attr_reader :outgoing, :frame_count

    def initialize
      @outgoing = +""
      @frame_count = 0
      @on_data = nil
      @on_process = nil
      @on_close = nil
    end

    def on_data(&block)
      @on_data = block
    end

    def on_extended_data(&_block)
      # SFTP channel extended data is not used by this harness.
    end

    def on_process(&block)
      @on_process = block
    end

    def on_close(&block)
      @on_close = block
    end

    def subsystem(_name, &block)
      # The fake SSH transport confirms the subsystem immediately.
      block.call(self, true)
    end

    def send_data(data)
      @outgoing << data.to_s
      data.bytesize
    end

    def close
      @on_close&.call(self)
    end

    # Parses all complete length-prefixed SFTP frames currently queued by the
    # client and hands them to the peer.
    def pump(peer)
      while @outgoing.bytesize >= 4
        length = @outgoing.unpack1("N")
        raise "invalid SFTP frame length #{length}" if length <= 0 || length > 16 * 1024 * 1024
        break if @outgoing.bytesize < length + 4

        frame = @outgoing.byteslice(0, length + 4)
        @outgoing = @outgoing.byteslice(length + 4..-1) || +""
        @frame_count += 1
        peer.handle_frame(frame, self)
      end
    end

    # Delivers one framed server packet into the SFTP session input and pumps
    # the session's packet dispatcher.
    def deliver(frame)
      @on_data&.call(self, frame)
      @on_process&.call(self)
    end
  end

  # Minimal Net::SSH session stand-in sufficient for Net::SFTP::Session.
  class FakeSSH
    attr_reader :logger, :channel

    def initialize(peer)
      @peer = peer
      @logger = Logger.new($stderr)
      @logger.level = Logger::FATAL
      @channel = nil
      @confirm_block = nil
    end

    def open_channel(&block)
      @channel = RecordingChannel.new
      @confirm_block = block
      @channel
    end

    # Drives the SFTP session's event loop the way Net::SSH's session loop
    # would: run the caller's pending predicate, and between iterations confirm
    # the channel once and flush client frames to the recording peer.
    def loop(&block)
      block ||= -> { true }
      iterations = 0
      while block.call
        iterations += 1
        raise "acceptance event loop did not converge" if iterations > 10_000

        if @confirm_block
          confirm = @confirm_block
          @confirm_block = nil
          confirm.call(@channel)
        end
        @channel&.pump(@peer)
      end
    end

    def shutdown!
      nil
    end

    def close
      nil
    end
  end

  # The recording fake SFTP server. Speaks just enough SFTP framing for the
  # scenarios and decodes attribute operations with the real protocol codec.
  class RecordingPeer
    include Net::SFTP::Constants::PacketTypes

    attr_reader :version, :operations, :packet_log, :frames_received

    def initialize(version)
      @version = version
      @operations = []
      @packet_log = []
      @frames_received = 0
      @open_seq = 0
    end

    def handle_frame(frame, channel)
      packet = Net::SFTP::Packet.new(frame.byteslice(4..-1))
      @frames_received += 1
      @packet_log << packet.type

      case packet.type
      when FXP_INIT
        offered = packet.read_long
        log("init", :offered_version, offered, :server_version, @version)
        send_frame(channel, FXP_VERSION, :long, @version)
      when FXP_OPEN
        request_id = packet.read_long
        path = packet.read_string
        @open_seq += 1
        handle = "fake-handle-#{@version}-#{@open_seq}"
        log("open", :id, request_id, :path, path, :handle, handle)
        send_frame(channel, FXP_HANDLE, :long, request_id, :string, handle)
      when FXP_CLOSE
        request_id = packet.read_long
        handle = packet.read_string
        log("close", :id, request_id, :handle, handle)
        send_status(channel, request_id, 0)
      when FXP_SETSTAT, FXP_FSETSTAT
        request_id = packet.read_long
        target = packet.read_string
        attrs_blob = packet.read
        record = decode_attribute_operation(packet.type, request_id, target, attrs_blob)
        @operations << record
        send_status(channel, request_id, 0)
      else
        # Other request types are not part of this acceptance.
      end
    end

    private

      def log(kind, *pairs)
        entry = { "kind" => kind, "protocol_version" => @version }
        pairs.each_slice(2) { |key, value| entry[key.to_s] = value }
        @packet_log << entry
      end

      def send_frame(channel, type, *spec)
        payload = Net::SSH::Buffer.from(:byte, type, *spec).to_s
        frame = Net::SSH::Buffer.from(:long, payload.bytesize, :raw, payload).to_s
        channel.deliver(frame)
      end

      def send_status(channel, request_id, code, message = "Ok")
        send_frame(channel, FXP_STATUS, :long, request_id, :long, code,
                   :string, message, :string, "en")
      end

      def attribute_class
        Net::SFTP::Protocol.const_get("V%02d" % @version)::Attributes
      end

      def decode_attribute_operation(packet_type, request_id, target, attrs_blob)
        attrs = attribute_class.from_buffer(Net::SSH::Buffer.new(attrs_blob))
        {
          "seq" => @operations.size + 1,
          "protocol_version" => @version,
          "op" => packet_type == FXP_SETSTAT ? "setstat" : "fsetstat",
          "packet_type" => packet_type,
          "request_id" => request_id,
          "target" => target,
          "raw_attributes_hex" => attrs_blob.unpack1("H*"),
          "decoded_attributes" => json_safe(attrs.attributes)
        }
      end

      def json_safe(value)
        case value
        when Hash
          value.each_with_object({}) { |(key, item), memo| memo[key.to_s] = json_safe(item) }
        when Array
          value.map { |item| json_safe(item) }
        when Struct
          json_safe(value.to_h)
        when Integer, String, TrueClass, FalseClass, NilClass
          value
        else
          value.to_s
        end
      end
  end

  class Runner
    def initialize
      @checks = []
      @version_sections = {}
      @all_operations = []
    end

    def run
      FileUtils.mkdir_p(ARTIFACT_DIR)
      policy = Net::SFTP::AttributePolicy.maintenance_window

      [4, 6].each do |version|
        section = run_version(version, policy)
        @version_sections[version.to_s] = section
        @all_operations.concat(section["received_operations"])
      end

      write_artifacts
      print_summary
      @checks.all? { |check| check[:ok] } ? 0 : 1
    rescue StandardError => error
      warn "ACCEPTANCE HARNESS ERROR: #{error.class}: #{error.message}"
      warn error.backtrace.first(12).join("\n")
      2
    end

    private

      def run_version(version, policy)
        puts "\n=== SFTP protocol v#{version}: AttributePolicy acceptance ==="
        peer = RecordingPeer.new(version)
        ssh = FakeSSH.new(peer)
        sftp = Net::SFTP::Session.new(ssh, version, attribute_policy: policy)
        sftp.connect!

        scenarios = {}
        begin
          scenarios["path_time_update"] = scenario_path_time(sftp, peer)
          scenarios["handle_time_update"] = scenario_handle_time(sftp, peer)
          scenarios["mixed_unapproved_one_request"] = scenario_mixed_rejection(sftp, peer)
          scenarios["capability_vs_approval"] = scenario_capability_distinction(sftp, peer, version)
          scenarios["combined_unsupported_and_unapproved"] = scenario_combined(sftp, peer, version)
          scenarios["approval_granted_change"] = scenario_approved(sftp, peer, version)
        ensure
          sftp.close_channel rescue nil
        end

        {
          "protocol_version" => version,
          "policy" => policy.to_h,
          "scenarios" => scenarios,
          "received_operations" => peer.operations
        }
      end

      def scenario_path_time(sftp, peer)
        label = "path time update allowed"
        before = peer.operations.size
        path_times = { :atime => T_PATH_ATIME, :mtime => T_PATH_MTIME }
        response = sftp.setstat!("/maint/window-file.log", path_times)
        op = peer.operations.last

        check(label, response.ok?, "response.ok?")
        check("#{label}: exactly one server operation", peer.operations.size == before + 1,
              "ops=#{peer.operations.size} before=#{before}")
        check("#{label}: recorded as FXP_SETSTAT", op && op["op"] == "setstat", op && op["op"])
        check("#{label}: target path preserved", op && op["target"] == "/maint/window-file.log", op && op["target"])
        check("#{label}: server decoded atime", op && op["decoded_attributes"]["atime"] == T_PATH_ATIME,
              op && op["decoded_attributes"].inspect)
        check("#{label}: server decoded mtime", op && op["decoded_attributes"]["mtime"] == T_PATH_MTIME)

        {
          "sequence" => "1-path",
          "call" => "sftp.setstat!(path, { atime:, mtime: })",
          "expect" => "submitted",
          "disposition" => "submitted",
          "response_ok" => response.ok?,
          "review" => sftp.attribute_reviews.last.to_h,
          "received_operation_seq" => op && op["seq"]
        }
      end

      def scenario_handle_time(sftp, peer)
        label = "handle time update allowed"
        handle = sftp.open!("/maint/window-file.log", "r")
        check("#{label}: open returned a handle", handle.is_a?(String) && !handle.empty?, handle.inspect)

        before = peer.operations.size
        handle_times = { :atime => T_HANDLE_ATIME, :mtime => T_HANDLE_MTIME }
        response = sftp.fsetstat!(handle, handle_times)
        op = peer.operations.last

        check(label, response.ok?, "response.ok?")
        check("#{label}: exactly one server operation", peer.operations.size == before + 1)
        check("#{label}: recorded as FXP_FSETSTAT", op && op["op"] == "fsetstat", op && op["op"])
        check("#{label}: target is the open handle", op && op["target"] == handle,
              "op_target=#{op && op['target'].inspect} handle=#{handle.inspect}")
        check("#{label}: server decoded handle atime", op && op["decoded_attributes"]["atime"] == T_HANDLE_ATIME)
        check("#{label}: server decoded handle mtime", op && op["decoded_attributes"]["mtime"] == T_HANDLE_MTIME)

        close_response = sftp.close!(handle)
        check("#{label}: handle close acknowledged", close_response.ok?)

        {
          "sequence" => "2-handle",
          "call" => "sftp.open! + sftp.fsetstat!(handle, atime:, mtime:) + close!",
          "expect" => "submitted",
          "disposition" => "submitted",
          "handle" => handle,
          "response_ok" => response.ok?,
          "review" => sftp.attribute_reviews.last.to_h,
          "received_operation_seq" => op && op["seq"]
        }
      end

      def scenario_mixed_rejection(sftp, peer)
        label = "mixed request with unapproved owner/permissions rejected atomically"
        before_ops = peer.operations.size
        before_frames = peer.frames_received
        mixed_attrs = { :mtime => T_MIXED_MTIME, :permissions => 0600, :owner => "ops" }
        error = nil
        begin
          sftp.setstat!("/maint/window-file.log", mixed_attrs)
        rescue Net::SFTP::AttributePolicyRejected => e
          error = e
        end

        check(label, !error.nil?, "expected AttributePolicyRejected")
        if error
          check("#{label}: error class is AttributePolicyRejected",
                error.class == Net::SFTP::AttributePolicyRejected, error.class.to_s)
          check("#{label}: reports whole change unsubmitted", error.submitted? == false)
          check("#{label}: gated fields are owner+permissions",
                error.approval_required_fields.sort == %i[owner permissions],
                error.approval_required_fields.inspect)
          check("#{label}: allowed time field classified separately",
                error.review.allowed_fields == [:mtime], error.review.allowed_fields.inspect)
          check("#{label}: review is attached and queryable",
                error.review.to_h[:submittable] == false)
        end
        check("#{label}: fake server received zero attribute operations",
              peer.operations.size == before_ops,
              "ops_before=#{before_ops} ops_after=#{peer.operations.size}")
        check("#{label}: no SFTP frame was emitted for the rejected call",
              peer.frames_received == before_frames,
              "frames_before=#{before_frames} frames_after=#{peer.frames_received}")

        {
          "sequence" => "3-mixed-unapproved",
          "call" => "sftp.setstat!(path, { mtime:, permissions: 0600, owner: 'ops' })",
          "expect" => "AttributePolicyRejected; zero server attribute ops",
          "disposition" => error ? "approval_rejected" : "unexpectedly_submitted",
          "error_class" => error && error.class.name,
          "error_message" => error && error.message,
          "submitted" => error ? error.submitted? : true,
          "denied_fields" => error && error.denied_fields.map(&:to_s),
          "approval_required_fields" => error && error.approval_required_fields.map(&:to_s),
          "review" => error && error.review.to_h,
          "server_operations_delta" => peer.operations.size - before_ops,
          "frames_emitted_delta" => peer.frames_received - before_frames
        }
      end

      def scenario_capability_distinction(sftp, peer, version)
        label = "unsupported protocol field is distinguishable from approval rejection"
        unsupported_field = version == 4 ? :mime_type : :future_sftp_field_xyz
        probe_attrs = { :mtime => T_MIXED_MTIME, unsupported_field => "text/plain" }
        error = nil
        begin
          sftp.setstat!("/maint/window-file.log", probe_attrs)
        rescue Net::SFTP::UnsupportedAttributeError => e
          error = e
        end

        check("#{label} (v#{version})", !error.nil?, "expected UnsupportedAttributeError")
        if error
          check("#{label}: reports the unsupported field",
                error.unsupported_fields == [unsupported_field],
                error.unsupported_fields.inspect)
          check("#{label}: capability error is not an approval rejection",
                !error.is_a?(Net::SFTP::AttributePolicyRejected))
          check("#{label}: protocol version recorded", error.protocol_version == version)
          check("#{label}: nothing submitted", error.submitted? == false)
        end
        ops_after_capability = peer.operations.size

        # On v6 :mime_type is encodable but not approved by the maintenance
        # rule, so the same field yields an approval rejection instead.
        mime_disposition = nil
        if version == 6
          mime_attrs = { :mtime => T_MIXED_MTIME, :mime_type => "text/plain" }
          rejection = nil
          begin
            sftp.setstat!("/maint/window-file.log", mime_attrs)
          rescue Net::SFTP::AttributePolicyRejected => e
            rejection = e
          end
          check("v6 mime_type is codec-supported but approval-gated", !rejection.nil?,
                "expected AttributePolicyRejected for mime_type on v6")
          mime_disposition = rejection && {
            "disposition" => "approval_rejected",
            "error_class" => rejection.class.name,
            "approval_required_fields" => rejection.approval_required_fields.map(&:to_s),
            "server_operations_delta" => peer.operations.size - ops_after_capability
          }
        end

        {
          "sequence" => "4-capability-vs-approval",
          "unsupported_field_probe" => unsupported_field.to_s,
          "capability_disposition" => error ? "unsupported_attribute" : "unexpectedly_submitted",
          "error_class" => error && error.class.name,
          "unsupported_fields" => error && error.unsupported_fields.map(&:to_s),
          "review" => error && error.review.to_h,
          "v6_mime_type_same_field_different_disposition" => mime_disposition,
          "server_operations_delta" => 0
        }
      end

      def scenario_combined(sftp, peer, version)
        label = "combined unapproved + version-unsupported request is held back with both dispositions"
        unsupported_field = version == 4 ? :mime_type : :future_sftp_field_xyz
        before = peer.operations.size
        combined_attrs = {
          :mtime => T_MIXED_MTIME,
          :permissions => 0600,
          unsupported_field => "x"
        }
        error = nil
        begin
          sftp.setstat!("/maint/window-file.log", combined_attrs)
        rescue Net::SFTP::AttributeOperationError => e
          error = e
        end

        check(label, error.is_a?(Net::SFTP::UnsupportedAttributeError),
              "expected UnsupportedAttributeError, got #{error.class rescue nil}")
        if error
          review = error.review
          check("#{label}: unsupported field classified",
                review.unsupported_fields == [unsupported_field], review.unsupported_fields.inspect)
          check("#{label}: unapproved permission still visible in review",
                review.approval_required_fields.include?(:permissions),
                review.approval_required_fields.inspect)
        end
        check("#{label}: server received zero ops", peer.operations.size == before)

        {
          "sequence" => "5-combined",
          "call" => "one request mixing allowed time, unapproved permissions and a version-unsupported field",
          "disposition" => error && error.class.name,
          "review" => error && error.review.to_h,
          "server_operations_delta" => peer.operations.size - before
        }
      end

      def scenario_approved(sftp, peer, version)
        label = "explicit approval grants owner/permissions change"
        approval = Net::SFTP::AttributeApproval.new(
          :reference => "APPR-#{version}-20261208-01",
          :fields => %i[permissions owner group],
          :granted_by => "change-approval-board"
        )
        before = peer.operations.size
        response = sftp.setstat!(
          "/maint/window-file.log",
          { :mtime => T_APPROVED_MTIME, :permissions => 0644, :owner => "deploy", :group => "ops" },
          :approval => approval
        )
        op = peer.operations.last

        check(label, response.ok?)
        check("#{label}: one server operation", peer.operations.size == before + 1)
        check("#{label}: permissions decoded as 0644", op && op["decoded_attributes"]["permissions"] == 0644,
              op && op["decoded_attributes"].inspect)
        check("#{label}: owner decoded", op && op["decoded_attributes"]["owner"] == "deploy")
        check("#{label}: group decoded", op && op["decoded_attributes"]["group"] == "ops")
        check("#{label}: approved mtime decoded", op && op["decoded_attributes"]["mtime"] == T_APPROVED_MTIME)

        {
          "sequence" => "6-approval-granted",
          "call" => "sftp.setstat!(path, { mtime:, permissions: 0644, owner:, group: }, approval: AttributeApproval(...))",
          "expect" => "submitted after out-of-band approval",
          "disposition" => "submitted",
          "response_ok" => response.ok?,
          "approval" => approval.to_h,
          "review" => sftp.attribute_reviews.last.to_h,
          "received_operation_seq" => op && op["seq"]
        }
      end

      def check(label, condition, detail = nil)
        @checks << { :label => label, :ok => condition, :detail => detail }
        if condition
          puts "  PASS  #{label}"
        else
          puts "  FAIL  #{label}#{detail ? " -- #{detail.inspect}" : ""}"
        end
      end

      def write_artifacts
        File.open(OPERATIONS_PATH, "w") do |io|
          @all_operations.each { |op| io.puts(JSON.generate(op)) }
        end

        report = {
          "acceptance" => "net-sftp optional attribute operation rule",
          "generated_at" => Time.now.utc.iso8601,
          "ruby_version" => RUBY_VERSION,
          "library_version" => Net::SFTP::Version::STRING,
          "mechanism" => "real Net::SFTP::Session over a recording fake SFTP peer; " \
                         "server decodes SETSTAT/FSETSTAT with the negotiated protocol Attributes codec",
          "headline_requirements" => [
            "path time update passes (v4 and v6)",
            "handle time update passes after open (v4 and v6)",
            "one request with an unapproved attribute is rejected and the server receives nothing",
            "protocol-unsupported fields are reported separately from approval rejection",
            "v4 and v6 codec evidence and business approval results are recorded per version"
          ],
          "checks_total" => @checks.size,
          "checks_failed" => @checks.count { |check| !check[:ok] },
          "failures" => @checks.reject { |check| check[:ok] },
          "server_received_operations_total" => @all_operations.size,
          "versions" => @version_sections
        }
        File.write(REPORT_PATH, JSON.pretty_generate(report))
      end

      def print_summary
        puts "\n--- evidence ---"
        puts "received operations JSONL: #{OPERATIONS_PATH}"
        puts "report JSON:              #{REPORT_PATH}"
        puts "server received #{@all_operations.size} attribute operation(s) total"
        @version_sections.each do |version, section|
          ops = section["received_operations"]
          by_op = ops.group_by { |op| op["op"] }.transform_values(&:size)
          puts "  v#{version}: #{ops.size} recorded op(s) #{by_op.inspect}; " \
               "scenarios=#{section['scenarios'].keys.size}"
        end
        failed = @checks.reject { |check| check[:ok] }
        if failed.empty?
          puts "\nACCEPTANCE PASSED (#{@checks.size} checks)"
        else
          puts "\nACCEPTANCE FAILED (#{failed.size} of #{@checks.size} checks failed)"
        end
      end
  end
end

exit AttributePolicyAcceptance::Runner.new.run
