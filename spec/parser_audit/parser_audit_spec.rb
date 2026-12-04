# frozen_string_literal: true

require "spec_helper"
require "tmpdir"
require "fileutils"
require_relative "../../lib/yard/parser_audit"

RSpec.describe YARD::ParserAudit do
  let(:work_dir) { Dir.mktmpdir("yard-parser-audit-spec-") }

  after do
    FileUtils.rm_rf(work_dir)
  end

  describe YARD::ParserAudit::Catalogue do
    it "registers exactly the two marker-only extensions" do
      expect(described_class.ids).to eq(%i[marker_alpha marker_beta])
      expect(described_class.entries.size).to eq(2)
    end

    it "points every entry at an existing local extension file" do
      described_class.entries.each do |entry|
        expect(File.file?(entry[:require_file])).to be(true), entry[:require_file]
        expect(entry[:object_prefix]).to match(/\AMARK_(ALPHA|BETA)\z/)
      end
    end
  end

  describe YARD::ParserAudit::DecisionGate do
    it "records one decision per catalogue entry and installs only the approved subset" do
      evidence = File.join(work_dir, "evidence")
      gate = described_class.new(%i[marker_alpha], run_id: "gate-seed", evidence_dir: evidence)
      gate.install!

      document = YARD::ParserAudit::DecisionGate.read_decisions(evidence)
      by_id = document[:decisions].each_with_object({}) do |decision, hash|
        hash[decision[:extension_id].to_sym] = decision
      end

      expect(by_id[:marker_alpha][:outcome]).to eq("installed")
      expect(by_id[:marker_alpha][:approved]).to be(true)
      expect(by_id[:marker_beta][:outcome]).to eq("denied")
      expect(by_id[:marker_beta][:approved]).to be(false)
      expect(by_id[:marker_beta][:run_id]).to eq("gate-seed")

      expect(YARD::Parser::SourceParser.parser_types[:marker_alpha])
        .to eq(YARD::ParserAudit::Extensions::MarkerAlpha)
      expect(YARD::Parser::SourceParser.parser_types.key?(:marker_beta)).to be(false)
      expect(File.file?(File.join(evidence, "decisions.json"))).to be(true)
      expect(File.file?(File.join(evidence, "invocations-gate-seed.jsonl"))).to be(true)
    end

    it "reports an approved id that is absent from the catalogue" do
      evidence = File.join(work_dir, "evidence")
      gate = described_class.new(%i[marker_alpha rogue_extension], run_id: "gate-unknown", evidence_dir: evidence)
      gate.install!

      outcomes = gate.decisions.map { |decision| decision[:outcome] }
      expect(outcomes).to include("unknown_approval")
      unknown = gate.decisions.find { |decision| decision[:extension_id] == :rogue_extension }
      expect(unknown[:approved]).to be(true)
    end

    it "removes parser registrations left by a wider earlier decision in the same process" do
      evidence_wide = File.join(work_dir, "wide")
      described_class.new(%i[marker_alpha marker_beta], run_id: "wide", evidence_dir: evidence_wide).install!
      expect(YARD::Parser::SourceParser.parser_types.key?(:marker_beta)).to be(true)

      evidence_narrow = File.join(work_dir, "narrow")
      described_class.new(%i[marker_alpha], run_id: "narrow", evidence_dir: evidence_narrow).install!
      expect(YARD::Parser::SourceParser.parser_types.key?(:marker_beta)).to be(false)
      expect(YARD::Parser::SourceParser.parser_types.key?(:marker_alpha)).to be(true)
    end
  end

  describe YARD::ParserAudit::Evidence do
    it "classifies the three required dispositions" do
      executed = described_class.classify(
        { outcome: "installed" }, [{ extension_id: :marker_alpha }]
      )
      not_run = described_class.classify(
        { outcome: "installed" }, []
      )
      not_approved = described_class.classify(
        { outcome: "denied" }, []
      )
      expect(executed).to eq(YARD::ParserAudit::Evidence::STATUS_EXECUTED)
      expect(not_run).to eq(YARD::ParserAudit::Evidence::STATUS_NOT_RUN)
      expect(not_approved).to eq(YARD::ParserAudit::Evidence::STATUS_NOT_APPROVED)
    end

    it "partitions objects by path and content fingerprint" do
      baseline = [
        { path: "OLD_SAME", fingerprint: "fp1" },
        { path: "OLD_CHANGED", fingerprint: "fp1" }
      ]
      final = [
        { path: "OLD_SAME", fingerprint: "fp1" },
        { path: "OLD_CHANGED", fingerprint: "fp2" },
        { path: "NEW", fingerprint: "fp3" }
      ]
      partition = described_class.partition_objects(baseline, final)
      expect(partition[:stale].map { |o| o[:path] }).to eq(["OLD_SAME"])
      expect(partition[:regenerated].map { |o| o[:path] }).to eq(["OLD_CHANGED"])
      expect(partition[:fresh].map { |o| o[:path] }).to eq(["NEW"])
    end
  end

  describe YARD::ParserAudit::Runner, "end-to-end marker scenario" do
    let(:fixtures) do
      [
        YARD::ParserAudit::Catalogue.fixture_path("alpha.mkalpha"),
        YARD::ParserAudit::Catalogue.fixture_path("beta.mkbeta")
      ]
    end
    let(:db) { File.join(work_dir, "cache.yardoc") }

    it "executes both extensions on a cold build and then reports the warm narrow reuse" do
      cold = YARD::ParserAudit::Runner.new(
        run_id: "spec-cold", db_path: db,
        evidence_dir: File.join(work_dir, "cold-ev"),
        approved_ids: %i[marker_alpha marker_beta]
      ).run(fixtures, phase: "seed", phase_title: "cold")

      cold_status = cold[:extensions].map { |ext| [ext[:extension_id], ext[:status]] }.to_h
      expect(cold_status).to eq(
        "marker_alpha" => YARD::ParserAudit::Evidence::STATUS_EXECUTED,
        "marker_beta" => YARD::ParserAudit::Evidence::STATUS_EXECUTED
      )
      alpha = cold[:extensions].find { |ext| ext[:extension_id] == "marker_alpha" }
      expect(alpha[:fresh_objects]).to include("MARK_ALPHA_ALPHA_MKALPHA")
      expect(File.read(File.join(work_dir, "cold-ev", "invocations-spec-cold.jsonl")).lines.size).to eq(2)

      narrow = YARD::ParserAudit::Runner.new(
        run_id: "spec-narrow", db_path: db,
        evidence_dir: File.join(work_dir, "narrow-ev"),
        approved_ids: %i[marker_alpha]
      ).run(fixtures, use_cache: true, phase: "narrow", phase_title: "narrow warm")

      by_id = narrow[:extensions].each_with_object({}) { |ext, hash| hash[ext[:extension_id]] = ext }
      # Unchanged inputs hit YARD's checksum gate, so even the approved alpha
      # parser is not called; beta is denied and its object survives stale.
      expect(by_id["marker_alpha"][:status]).to eq(YARD::ParserAudit::Evidence::STATUS_NOT_RUN)
      expect(by_id["marker_alpha"][:decision_outcome]).to eq("installed")
      expect(by_id["marker_beta"][:status]).to eq(YARD::ParserAudit::Evidence::STATUS_NOT_APPROVED)
      expect(by_id["marker_beta"][:decision_outcome]).to eq("denied")
      expect(by_id["marker_beta"][:stale_objects]).to include("MARK_BETA_BETA_MKBETA")
      expect(by_id["marker_alpha"][:stale_objects]).to include("MARK_ALPHA_ALPHA_MKALPHA")
      expect(narrow[:checksum_analysis].all? { |item| item[:checksum_hit] }).to be(true)
    end
  end
end
