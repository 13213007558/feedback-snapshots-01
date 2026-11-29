# frozen_string_literal: true

require "hanami/middleware/body_parser"
require "hanami/middleware/body_parser/json_parser"

RSpec.describe Hanami::Middleware::BodyParser::Approvals do
  subject(:approvals) { described_class.new }

  let(:parser) { Hanami::Middleware::BodyParser::JsonParser.new }

  describe "#approve" do
    it "returns an approval covering the given subtree" do
      approval = approvals.approve("/admin", parser: parser, generation: 1)

      expect(approval.scope).to eq("/admin")
      expect(approval.parser).to be(parser)
      expect(approval.generation).to eq(1)
    end

    it "normalises a scope without a leading slash" do
      approval = approvals.approve("admin/", parser: parser, generation: 1)

      expect(approval.scope).to eq("/admin")
    end
  end

  describe "#for" do
    it "covers the scope itself and routes beneath it" do
      approvals.approve("/admin", parser: parser, generation: 1)

      expect(approvals.for("/admin")).not_to be_nil
      expect(approvals.for("/admin/books")).not_to be_nil
      expect(approvals.for("/admin/books/:id")).not_to be_nil
    end

    it "does not cover routes that only share leading characters" do
      approvals.approve("/admin", parser: parser, generation: 1)

      expect(approvals.for("/administrator/books")).to be_nil
      expect(approvals.for("/admin2/books")).to be_nil
    end

    it "does not cover a nil path" do
      approvals.approve("/admin", parser: parser, generation: 1)

      expect(approvals.for(nil)).to be_nil
    end

    it "lets the most specific approval win" do
      outer = approvals.approve("/admin", parser: parser, generation: 1)
      inner = approvals.approve("/admin/reports", parser: parser, generation: 1)

      expect(approvals.for("/admin/reports/daily")).to be(inner)
      expect(approvals.for("/admin/books")).to be(outer)
    end
  end

  describe "replacing an approval" do
    it "keeps only the new generation for that scope" do
      approvals.approve("/admin", parser: parser, generation: 1)
      replacement = approvals.approve("/admin", parser: parser, generation: 2)

      expect(approvals.to_a).to eq([replacement])
      expect(approvals.for("/admin/books").generation).to eq(2)
    end

    it "leaves approvals for other scopes in place" do
      other = approvals.approve("/public", parser: parser, generation: 1)
      approvals.approve("/admin", parser: parser, generation: 1)
      approvals.approve("/admin", parser: parser, generation: 2)

      expect(approvals.for("/public/books")).to be(other)
    end
  end
end
