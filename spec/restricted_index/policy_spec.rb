# frozen_string_literal: true
require File.dirname(__FILE__) + '/spec_helper'

RSpec.describe YARD::RestrictedIndex::Policy do
  it "defaults to public visibility and internal tag denial" do
    policy = described_class.new
    expect(policy.approved_visibility).to eq [:public]
    expect(policy.deny_tags).to eq [:internal, :private]
    expect(policy.exclude_types).to eq [:macro]
    expect(policy.strip_source_comments).to be true
  end

  it "round-trips through a persisted hash" do
    policy = described_class.new(
      :visibility => [:protected],
      :deny_tags => [:secret],
      :approved_tags => [:return],
      :strip_source_comments => false
    )
    restored = described_class.from_h(Marshal.load(Marshal.dump(policy.to_h)))
    expect(restored.approved_visibility).to eq [:protected]
    expect(restored.deny_tags).to eq [:secret]
    expect(restored.approved_tags).to eq [:return]
    expect(restored.strip_source_comments).to be false
  end

  it "denies @private and internal @api values as whole objects" do
    policy = described_class.new
    obj = CodeObjects::MethodObject.new(:root, :hidden)
    obj.add_tag(YARD::Tags::Tag.new(:private, nil))
    expect(policy.object_approved?(obj)).to be false

    api_obj = CodeObjects::MethodObject.new(:root, :api_hidden)
    api_obj.add_tag(YARD::Tags::Tag.new(:api, 'private'))
    expect(policy.object_approved?(api_obj)).to be false
  end

  it "denies @api values that are followed by explanatory text" do
    policy = described_class.new
    obj = CodeObjects::MethodObject.new(:root, :api_hidden)
    obj.add_tag(YARD::Tags::Tag.new(:api, 'internal note about the audit path'))
    expect(policy.object_approved?(obj)).to be false
    expect(policy.tag_denied?(obj.tag(:api))).to be true
  end

  it "denies non-public visibility and macros" do
    policy = described_class.new
    obj = CodeObjects::MethodObject.new(:root, :internal) {|o| o.visibility = :private }
    expect(policy.object_approved?(obj)).to be false
    macro = CodeObjects::MacroObject.create('m', 'data')
    expect(policy.object_approved?(macro)).to be false
  end

  it "keeps only approved tags when a whitelist is set" do
    policy = described_class.new(:approved_tags => [:return])
    expect(policy.tag_approved?(YARD::Tags::Tag.new(:return, 'x'))).to be true
    expect(policy.tag_approved?(YARD::Tags::Tag.new(:param, 'x'))).to be false
    expect(policy.tag_approved?(YARD::Tags::Tag.new(:internal, 'x'))).to be false
  end
end
