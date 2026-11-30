# frozen_string_literal: true

require "dry/configurable"

RSpec.describe Dry::Configurable::Setting do
  it "defaults to a public setting" do
    setting = Dry::Configurable::Setting.new(:name, default: "value")

    expect(setting).not_to be_private
  end

  it "records the private option" do
    setting = Dry::Configurable::Setting.new(:name, default: "value", private: true)

    expect(setting).to be_private
    expect(setting.options[:private]).to be(true)
  end

  it "keeps private settings readable through the regular config API" do
    klass = Class.new do
      extend Dry::Configurable

      setting :secret, default: "s3cr3t", private: true
    end

    expect(klass.config.secret).to eq("s3cr3t")
  end
end
