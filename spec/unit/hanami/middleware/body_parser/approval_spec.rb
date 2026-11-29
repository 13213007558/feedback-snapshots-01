# frozen_string_literal: true

require "hanami/middleware/body_parser"
require "hanami/middleware/body_parser/json_parser"

RSpec.describe Hanami::Middleware::BodyParser::Approval do
  subject(:approval) { described_class.new(scope: scope, parser: parser, generation: 1) }

  let(:scope) { "/admin" }
  let(:parser) { Hanami::Middleware::BodyParser::JsonParser.new }

  describe "#covers?" do
    it "covers the scope's own route" do
      expect(approval.covers?("/admin")).to be(true)
    end

    it "covers nested routes, including variable segments" do
      expect(approval.covers?("/admin/books")).to be(true)
      expect(approval.covers?("/admin/books/:id")).to be(true)
    end

    it "does not cover a route sharing only a string prefix" do
      expect(approval.covers?("/administrator")).to be(false)
      expect(approval.covers?("/admin2/books")).to be(false)
    end

    it "does not cover a nil path" do
      expect(approval.covers?(nil)).to be(false)
    end

    context "with a root scope" do
      let(:scope) { "/" }

      it "covers every route" do
        expect(approval.covers?("/")).to be(true)
        expect(approval.covers?("/admin/books")).to be(true)
      end
    end

    context "with a dynamic scope" do
      let(:scope) { "/tenants/:tenant_id" }

      it "covers the matching routes" do
        expect(approval.covers?("/tenants/:tenant_id/reports")).to be(true)
      end

      it "does not cover a different subtree" do
        expect(approval.covers?("/tenants/reports")).to be(false)
      end
    end
  end

  describe "#to_env" do
    it "describes the approval without exposing the parser instance" do
      expect(approval.to_env).to eq(
        scope: "/admin",
        generation: 1,
        parser: "Hanami::Middleware::BodyParser::JsonParser"
      )
    end
  end
end
