# frozen_string_literal: true
require "spec_helper"
require "tmpdir"
require_relative "../../examples/referrer_attribution/fixture"
require_relative "../../examples/referrer_attribution/build"
require_relative "../../examples/referrer_attribution/check"

describe "Referrer-Policy offline attribution fixture" do
  before(:each) do
    reset_config
  end

  after(:each) do
    reset_config
  end

  it "separates default policy, named override, and missing intermediate evidence" do
    timeline = ReferrerAttribution.timeline
    paths = timeline["paths"].to_h { |path| [path["path"], path] }

    expect(paths.keys).to eq(ReferrerAttribution::APPROVED_PATH_CODES)
    expect(paths.values.map { |path| path["hops"].length }).to eq([4, 4, 4])

    path_a = paths.fetch("PATH-A")["hops"]
    expect(path_a.map { |hop| hop["attribution"] }).to eq(%w(default_policy named_override default_policy named_override))
    expect(path_a[1].dig("provenance", "middleware_header")).to eq("no-referrer")

    path_b = paths.fetch("PATH-B")["hops"]
    expect(path_b.map { |hop| hop["attribution"] }).to eq(%w(default_policy default_policy named_override named_override))
    expect(path_b[2].dig("provenance", "middleware_header")).to eq("no-referrer")

    control = paths.fetch("CONTROL")["hops"]
    expect(control.map { |hop| hop["attribution"] }).to eq(%w(default_policy unattributable unattributable named_override))
    expect(control[1]["app_response"]).to be_nil
    expect(control[1]["middleware_response"]).to be_nil
    expect(control[2]["app_response"]).to be_nil
    expect(control[2]["middleware_response"]).to be_nil
  end

  it "records application and middleware responses separately" do
    timeline = ReferrerAttribution.timeline

    timeline["paths"].each do |path|
      path["hops"].select { |hop| hop["executed"] }.each do |hop|
        app_policy = hop.dig("app_response", "headers", "referrer-policy")
        wire_policy = hop.dig("middleware_response", "headers", "referrer-policy")
        expect(app_policy).not_to be_nil
        expect(wire_policy).not_to be_nil
        expect(hop.dig("provenance", "set_by")).to eq("middleware_overwrite")
      end
    end
  end

  it "keeps artifacts free of raw URLs and hostnames" do
    Dir.mktmpdir do |directory|
      data = ReferrerAttribution::Build.write(directory)
      violations = ReferrerAttribution::Checker.new(data, directory: directory).check!

      expect(violations).to be_empty
      artifact_text = Dir.glob(File.join(directory, "*")).map { |file| File.read(file) }.join
      expect(artifact_text).not_to match(%r{https?://})
      expect(artifact_text).not_to match(/\b[a-z0-9-]+\.(?:test|example|invalid)\b/i)
    end
  end

  it "detects copying the terminal header onto earlier hops" do
    data = ReferrerAttribution.timeline
    violations = ReferrerAttribution::Checker.new(ReferrerAttribution::Tamper.copy_final_header(data)).check!
    codes = violations.map { |violation| violation["code"] }

    expect(codes).to include("final_header_copied")
    expect(codes).to include("middleware_policy_mismatch")
  end

  it "detects filling a missing intermediate response with the global default" do
    data = ReferrerAttribution.timeline
    violations = ReferrerAttribution::Checker.new(ReferrerAttribution::Tamper.fill_missing_with_default(data)).check!
    codes = violations.map { |violation| violation["code"] }

    expect(codes).to include("missing_hop_executed")
    expect(codes).to include("missing_hop_has_response")
    expect(codes).to include("missing_global_default_injected")
  end

  it "detects replacing a named override with the default" do
    data = ReferrerAttribution.timeline
    violations = ReferrerAttribution::Checker.new(ReferrerAttribution::Tamper.replace_named_with_default(data)).check!
    codes = violations.map { |violation| violation["code"] }

    expect(codes).to include("named_override_replaced_with_default")
    expect(codes).to include("attribution_mismatch")
  end
end
