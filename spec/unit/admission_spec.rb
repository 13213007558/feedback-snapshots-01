# frozen_string_literal: true

require "dry/system/component"
require "dry/system/config/namespace"
require "dry/system/identifier"

RSpec.describe "Component admission" do
  let(:namespace) { Dry::System::Config::Namespace.default_root }
  let(:file_path) { SPEC_ROOT.join("fixtures/admission/approved/widget.rb").to_s }

  let(:component) {
    Dry::System::Component.new(
      Dry::System::Identifier.new(identifier),
      file_path: file_path,
      namespace: namespace,
      admission: admission
    )
  }

  let(:identifier) { "approved.widget" }
  let(:admission) { nil }

  context "no policy configured" do
    let(:admission) { nil }

    it "admits the component" do
      expect(component).to be_admitted
    end
  end

  context "boolean policy" do
    let(:admission) { false }

    it "rejects the component" do
      expect(component).not_to be_admitted
      expect { component.assert_admitted! }.to raise_error(
        Dry::System::ComponentNotAdmittedError, /approved.widget/
      )
    end
  end

  context "callable policy" do
    let(:admission) {
      proc do |c|
        c.identifier.key.start_with?("approved") &&
          c.real_file_path.to_s.include?("admission/approved/")
      end
    }

    it "admits by identifier and real definition path" do
      expect(component).to be_admitted
    end

    context "when the identifier is approved but the definition path is not" do
      let(:file_path) { SPEC_ROOT.join("fixtures/admission/other/widget.rb").to_s }

      it "rejects the component, regardless of the identifier" do
        expect(component).not_to be_admitted
      end
    end

    context "when the definition path is approved but the identifier is not" do
      let(:identifier) { "other.widget" }

      it "rejects the component, regardless of the definition path" do
        expect(component).not_to be_admitted
      end
    end
  end

  describe "#real_file_path" do
    it "resolves the true definition location" do
      expect(component.real_file_path.to_s).to end_with("fixtures/admission/approved/widget.rb")
    end
  end
end
