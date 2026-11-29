# frozen_string_literal: true

require "json"
require "fileutils"
require_relative "fixture"

# Checks generated timelines and artifacts. A check returns a list of
# violations; an empty list means the records are safe to attribute.
module ReferrerAttribution
  class Checker
    RESULT_KEYS = %w(status headers location_target).freeze
    HEADER_KEYS = %w(content-type referrer-policy).freeze
    PROVENANCE_KEYS = %w(app_header middleware_header set_by).freeze
    TOP_KEYS = %w(fixture fixture_version approved_target_codes approved_path_codes default_policy paths).freeze
    PATH_KEYS = %w(path planned_shape terminal_target hops).freeze
    EXECUTED_HOP_KEYS = %w(path hop executed from_target to_target app_response middleware_response config_basis attribution provenance).freeze
    MISSING_HOP_KEYS = %w(path hop executed planned_target from_target to_target app_response middleware_response config_basis attribution provenance).freeze
    MAX_HOPS = 4
    SAFE_ATTRIBUTIONS = %w(default_policy named_override unattributable).freeze
    SAFE_SET_BY = %w(app middleware_added middleware_overwrite none unattributable).freeze

    def initialize(data, directory: nil)
      @data = data
      @directory = directory
      @violations = []
    end

    def check!
      check_top_level
      check_paths
      check_artifacts_text if @directory
      @violations
    end

    private

    def violation(path, hop, code, detail)
      @violations << {"path" => path, "hop" => hop, "code" => code, "detail" => detail}
    end

    def check_top_level
      unexpected = @data.keys - TOP_KEYS
      violation(nil, nil, "unapproved_record_key", "top-level keys: #{unexpected.sort.inspect}") unless unexpected.empty?

      unless @data["approved_target_codes"] == APPROVED_TARGET_CODES
        violation(nil, nil, "target_allowlist_changed", "approved target codes changed")
      end
      unless @data["approved_path_codes"] == APPROVED_PATH_CODES
        violation(nil, nil, "path_allowlist_changed", "approved path codes changed")
      end
      unless @data["default_policy"] == DEFAULT_POLICY
        violation(nil, nil, "default_policy_changed", "default policy changed")
      end
    end

    def check_paths
      paths = @data["paths"]
      unless paths.map { |path| path["path"] } == APPROVED_PATH_CODES
        violation(nil, nil, "path_set_mismatch", "paths changed or reordered")
      end

      paths.each { |path| check_path(path) }

      terminals = paths.map do |path|
        final = path["hops"].select { |hop| hop["executed"] }.last
        final && [final["to_target"], final.dig("middleware_response", "status")]
      end
      unless terminals.compact.uniq == [[nil, 200]]
        violation(nil, nil, "terminal_mismatch", "paths do not share one 200 terminal page: #{terminals.inspect}")
      end
    end

    def check_path(path)
      path_code = path["path"]
      expected = PATHS.fetch(path_code)
      hops = path["hops"]

      unexpected = path.keys - PATH_KEYS
      violation(path_code, nil, "unapproved_record_key", "path keys: #{unexpected.sort.inspect}") unless unexpected.empty?
      unless path["planned_shape"] == PLANNED_SHAPE
        violation(path_code, nil, "planned_shape_mismatch", "planned shape changed")
      end
      unless path["terminal_target"] == "LANDING-1"
        violation(path_code, nil, "terminal_target_changed", "terminal target changed")
      end
      unless hops.map { |hop| hop["hop"] } == (1..MAX_HOPS).to_a
        violation(path_code, nil, "hop_sequence_mismatch", "hops are not numbered 1..#{MAX_HOPS}")
      end

      check_continuity(path_code, hops)
      hops.each_with_index do |hop, index|
        check_attribution_vocabulary(path_code, hop)
        step = expected.fetch(index)
        if step[:missing]
          check_missing_hop(path_code, hop, step[:missing])
        else
          check_executed_hop(path_code, hop, step)
        end
      end
      check_final_header_not_copied(path)
    end

    def check_attribution_vocabulary(path_code, hop)
      unless SAFE_ATTRIBUTIONS.include?(hop["attribution"])
        violation(path_code, hop["hop"], "unknown_attribution", "attribution #{hop["attribution"].inspect} is not recognized")
      end
      set_by = hop.dig("provenance", "set_by")
      unless SAFE_SET_BY.include?(set_by)
        violation(path_code, hop["hop"], "unknown_provenance", "set_by #{set_by.inspect} is not recognized")
      end
    end

    # A hop's source must be where the previous executed hop delivered the
    # browser. Missing hops may be planned but must not bridge unrelated
    # executed hops unless the plan says so.
    def check_continuity(path_code, hops)
      previous = nil
      hops.each do |hop|
        next unless hop["executed"]

        if previous.nil?
          unless hop["from_target"] == "EDGE-1"
            violation(path_code, hop["hop"], "continuity_mismatch", "first executed hop does not start at EDGE-1")
          end
        elsif hop["from_target"] != previous
          violation(path_code, hop["hop"], "continuity_mismatch", "hop starts at #{hop["from_target"].inspect} but previous delivered to #{previous.inspect}")
        end
        previous = hop["to_target"]
      end
    end

    def check_missing_hop(path_code, hop, planned_target)
      unexpected = hop.keys - MISSING_HOP_KEYS
      violation(path_code, hop["hop"], "unapproved_record_key", "missing-hop keys: #{unexpected.sort.inspect}") unless unexpected.empty?

      unless hop["executed"] == false
        violation(path_code, hop["hop"], "missing_hop_executed", "planned missing hop is marked executed")
      end
      if hop["app_response"] || hop["middleware_response"]
        violation(path_code, hop["hop"], "missing_hop_has_response", "missing hop carries a fabricated response")
      end
      if hop.dig("provenance", "middleware_header") || hop["attribution"] != "unattributable"
        violation(path_code, hop["hop"], "missing_global_default_injected", "missing hop was attributed to a policy")
      end
      unless hop["planned_target"] == planned_target
        violation(path_code, hop["hop"], "missing_target_changed", "planned target changed")
      end
      check_provenance_shape(path_code, hop)
    end

    def check_executed_hop(path_code, hop, step)
      unexpected = hop.keys - EXECUTED_HOP_KEYS
      violation(path_code, hop["hop"], "unapproved_record_key", "executed-hop keys: #{unexpected.sort.inspect}") unless unexpected.empty?

      unless hop["executed"] == true
        violation(path_code, hop["hop"], "executed_hop_marked_missing", "executed hop is marked missing")
        return
      end

      check_result(path_code, hop, "app_response")
      check_result(path_code, hop, "middleware_response")
      check_provenance_shape(path_code, hop)

      app_policy = hop.dig("app_response", "headers", "referrer-policy")
      wire_policy = hop.dig("middleware_response", "headers", "referrer-policy")
      expected_policy = step[:override] ? NAMED_POLICIES.fetch(step[:override]) : DEFAULT_POLICY

      unless app_policy == step[:app_policy]
        violation(path_code, hop["hop"], "app_policy_mismatch", "app sent #{app_policy.inspect}")
      end

      if wire_policy != expected_policy
        code =
          if step[:override] && wire_policy == DEFAULT_POLICY
            "named_override_replaced_with_default"
          else
            "middleware_policy_mismatch"
          end
        violation(path_code, hop["hop"], code, "wire sent #{wire_policy.inspect}, expected #{expected_policy.inspect}")
      end

      expected_attribution = step[:override] ? "named_override" : "default_policy"
      unless hop["attribution"] == expected_attribution
        violation(path_code, hop["hop"], "attribution_mismatch", "attributed as #{hop["attribution"].inspect}")
      end

      expected_set_by =
        if wire_policy.nil?
          "none"
        elsif app_policy.nil?
          "middleware_added"
        elsif app_policy == wire_policy
          "app"
        else
          "middleware_overwrite"
        end
      unless hop.dig("provenance", "set_by") == expected_set_by
        violation(path_code, hop["hop"], "provenance_mismatch", "set_by is #{hop.dig("provenance", "set_by").inspect}")
      end
      unless hop.dig("provenance", "app_header") == app_policy && hop.dig("provenance", "middleware_header") == wire_policy
        violation(path_code, hop["hop"], "provenance_snapshot_mismatch", "provenance does not match recorded responses")
      end

      unless hop["to_target"] == step[:to]
        violation(path_code, hop["hop"], "target_mismatch", "to_target is #{hop["to_target"].inspect}")
      end
      unless hop.dig("middleware_response", "location_target") == hop["to_target"]
        violation(path_code, hop["hop"], "location_target_mismatch", "middleware location_target disagrees with to_target")
      end

      expected_basis = step[:override] ? "named:#{step[:override]}" : "default"
      unless hop["config_basis"] == expected_basis
        violation(path_code, hop["hop"], "config_basis_mismatch", "config basis is #{hop["config_basis"].inspect}")
      end
    end

    def check_result(path_code, hop, side)
      result = hop[side]
      unless result.is_a?(Hash)
        violation(path_code, hop["hop"], "#{side}_missing", "#{side} is not recorded")
        return
      end

      unexpected = result.keys - RESULT_KEYS
      violation(path_code, hop["hop"], "unapproved_record_key", "#{side} keys: #{unexpected.sort.inspect}") unless unexpected.empty?

      headers = result["headers"]
      unless headers.is_a?(Hash)
        violation(path_code, hop["hop"], "#{side}_headers_missing", "#{side} headers are not recorded")
        return
      end

      unexpected_headers = headers.keys - HEADER_KEYS
      violation(path_code, hop["hop"], "unapproved_header_key", "#{side} headers: #{unexpected_headers.sort.inspect}") unless unexpected_headers.empty?
    end

    def check_provenance_shape(path_code, hop)
      provenance = hop["provenance"]
      unless provenance.is_a?(Hash)
        violation(path_code, hop["hop"], "provenance_missing", "provenance is not recorded")
        return
      end

      unexpected = provenance.keys - PROVENANCE_KEYS
      violation(path_code, hop["hop"], "unapproved_record_key", "provenance keys: #{unexpected.sort.inspect}") unless unexpected.empty?
    end

    def check_final_header_not_copied(path)
      executed = path["hops"].select { |hop| hop["executed"] }
      final_hop = executed.last
      return unless final_hop

      final_policy = final_hop.dig("provenance", "middleware_header")
      return if final_policy.nil?

      executed[0...-1].each do |hop|
        next unless hop.dig("provenance", "middleware_header") == final_policy

        legitimate = hop["attribution"] == "named_override" ? NAMED_POLICIES.values : [DEFAULT_POLICY]
        next if legitimate.include?(final_policy)

        violation(path["path"], hop["hop"], "final_header_copied", "terminal policy #{final_policy.inspect} appears on an earlier hop")
      end
    end

    # Scan the public artifacts for raw hosts, URLs, and non-approved keys.
    def check_artifacts_text
      raw_url = %r{https?://}i
      hostname = /\b[a-z0-9-]+\.(?:test|example|invalid|localhost)\b/i
      Dir.glob(File.join(@directory, "*")).sort.each do |file|
        next unless File.file?(file)

        File.read(file).each_line.with_index(1) do |line, number|
          if line.match?(raw_url) || line.match?(hostname)
            violation(nil, nil, "raw_url_in_artifact", "#{File.basename(file)}:#{number} contains a URL or hostname")
          end
        end
      end
    end
  end

  module Tamper
    module_function

    def copy_final_header(data)
      mutate(data) do |path|
        final_hop = path["hops"].select { |hop| hop["executed"] }.last
        next if final_hop.nil?

        final_policy = final_hop.dig("provenance", "middleware_header")
        path["hops"].each do |hop|
          next if hop.equal?(final_hop) || !hop["executed"]

          hop["provenance"]["middleware_header"] = final_policy
          hop["middleware_response"]["headers"]["referrer-policy"] = final_policy
        end
      end
    end

    def fill_missing_with_default(data)
      mutate(data) do |path|
        path["hops"].each do |hop|
          next if hop["executed"]

          hop["executed"] = true
          hop["app_response"] = {"status" => 302, "headers" => {"content-type" => "text/plain"}}
          hop["middleware_response"] = {
            "status" => 302,
            "headers" => {"content-type" => "text/plain", "referrer-policy" => DEFAULT_POLICY},
            "location_target" => "LANDING-1",
          }
          hop["provenance"] = {
            "app_header" => nil,
            "middleware_header" => DEFAULT_POLICY,
            "set_by" => "middleware_added",
          }
          hop["attribution"] = "default_policy"
        end
      end
    end

    def replace_named_with_default(data)
      mutate(data) do |path|
        path["hops"].each do |hop|
          next unless hop["executed"] && hop["attribution"] == "named_override"

          hop["provenance"]["middleware_header"] = DEFAULT_POLICY
          hop["middleware_response"]["headers"]["referrer-policy"] = DEFAULT_POLICY
          hop["attribution"] = "default_policy"
        end
      end
    end

    def mutate(data)
      copy = Marshal.load(Marshal.dump(data))
      copy["paths"].each { |path| yield(path) }
      copy
    end
  end

  TAMPERS = {
    "copy_final_header" => ->(data) { Tamper.copy_final_header(data) },
    "fill_missing_with_default" => ->(data) { Tamper.fill_missing_with_default(data) },
    "replace_named_with_default" => ->(data) { Tamper.replace_named_with_default(data) },
  }.freeze

  def self.self_test(data)
    failures = []
    TAMPERS.each do |name, tamper|
      violations = Checker.new(tamper.call(data)).check!
      if violations.empty?
        failures << "#{name}: tampering was not detected"
      else
        codes = violations.map { |violation| violation["code"] }.uniq.sort
        puts "tamper #{name}: detected (#{codes.join(", ")})"
      end
    end
    failures
  end

  def self.check_artifacts(directory)
    data = JSON.parse(File.read(File.join(directory, "timeline.json")))
    Checker.new(data, directory: directory).check!
  end
end
