# frozen_string_literal: true

require "dry/validation/contract"

RSpec.describe Dry::Validation::Result, "error views" do
  subject(:result) { contract.call(input) }

  let(:fixture) { SPEC_ROOT.join("fixtures/messages/errors.disclosure.yml").realpath }

  let(:contract_class) do
    fixture_path = fixture

    Class.new(Dry::Validation::Contract) do
      config.messages.backend = :i18n
      config.messages.load_paths << fixture_path
      config.locale_fallbacks = %i[en]
      config.disclosure_policy = {
        visible_tokens: %i[limit unit],
        public_tokens: {limit: 5, unit: "pcs"},
        public_rules: {toddler: "count_limit"}
      }

      params do
        required(:items).array(:hash) do
          required(:name).filled(:string)
          required(:qty).filled(:integer)
        end
      end

      rule(:items).each do |index:|
        if values[:items][index][:qty] > 5
          key([:items, index, :qty]).failure(
            {
              text: :toddler,
              rule_id: "INTERNAL-RULE-ZX9",
              internal_code: "CONF-8842"
            },
            index: index,
            limit: 5,
            unit: "pcs",
            internal_code: "CONF-8842"
          )
        end
      end
    end
  end

  let(:contract) do
    contract_class.new
  end

  let(:input) do
    {
      items: [
        {name: "ok", qty: "nope"},
        {name: "bad", qty: 9}
      ]
    }
  end

  let(:secret_markers) do
    %w[INTERNAL-RULE-ZX9 CONF-8842 toddler]
  end

  before do
    I18n.available_locales = %i[en pl]
    contract_class
  end

  def serialized(message_set)
    message_set.to_a.map { |message|
      [
        message.text,
        message.path.inspect,
        message.meta.inspect,
        (message.params.inspect if message.respond_to?(:params)),
        (message.rule.inspect if message.respond_to?(:rule))
      ].compact.join(" ")
    }.join("\n")
  end

  describe "#public_errors" do
    it "keeps schema and rule failures with list indices visible" do
      expect(result.public_errors.to_h).to eql(
        items: {
          0 => {qty: ["must be an integer"]},
          1 => {qty: ["item [redacted] allows at most 5 pcs"]}
        }
      )
    end

    it "never exposes confidential rule identifiers or interpolation values" do
      %i[en pl].each do |locale|
        output = serialized(result.public_errors(locale: locale))

        secret_markers.each do |marker|
          expect(output).not_to include(marker)
        end
      end
    end

    it "keeps the same paths and list indices as the original errors" do
      expect(result.public_errors.map(&:path)).to eql(
        result.errors.map(&:path)
      )
      expect(result.public_errors.map(&:path)).to eql(
        [[:items, 0, :qty], [:items, 1, :qty]]
      )
    end

    it "keeps approved interpolation values and localizes the message" do
      message = result.public_errors(locale: :en).to_a.last

      expect(message.text).to include("at most 5 pcs")
      expect(message.text).not_to include("1 allows")
      expect(message.params).to eql(limit: 5, unit: "pcs")
      expect(message.rule).to eql("count_limit")
    end

    it "uses the fallback locale for missing rule and schema translations" do
      public_pl = result.public_errors(locale: :pl)

      expect(public_pl.to_h.dig(:items, 0, :qty)).to eql(["musi być liczbą całkowitą"])
      expect(public_pl.to_h.dig(:items, 1, :qty, 0)).to include("at most 5 pcs")
      expect(public_pl.to_h.dig(:items, 1, :qty, 0)).not_to include("CONF-8842")
    end

    it "does not leak confidential metadata in any locale" do
      %i[en pl].each do |locale|
        public_meta = result.public_errors(locale: locale).to_a.map(&:meta).inspect

        expect(public_meta).not_to include("INTERNAL-RULE-ZX9")
        expect(public_meta).not_to include("CONF-8842")
      end
    end

    it "leaves the original result and errors untouched" do
      before_errors = result.errors.to_h
      before_public = result.public_errors.to_h

      2.times { result.public_errors(locale: :pl) }
      2.times { result.support_errors(locale: :en) }

      expect(result.errors.to_h).to eql(before_errors)
      expect(result.public_errors.to_h).to eql(before_public)
      expect(result).to be_frozen
    end
  end

  describe "#support_errors" do
    it "keeps the original rule identifier, metadata and interpolation values" do
      failure = result.support_errors.to_a.last

      expect(failure.rule).to eql(:toddler)
      expect(failure.params).to eql(
        index: 1,
        limit: 5,
        unit: "pcs",
        internal_code: "CONF-8842"
      )
      expect(failure.meta).to eql(
        rule_id: "INTERNAL-RULE-ZX9",
        internal_code: "CONF-8842"
      )
    end

    it "locates the same error as the original result" do
      expect(result.support_errors.map(&:path)).to eql(result.errors.map(&:path))
      expect(result.support_errors.to_a.last.text).to include("item 1 allows at most 5 pcs")
    end

    it "uses fallbacks for a partial locale" do
      support_pl = result.support_errors(locale: :pl)

      expect(support_pl.to_h.dig(:items, 0, :qty)).to eql(["musi być liczbą całkowitą"])
      expect(support_pl.to_h.dig(:items, 1, :qty, 0, :text)).to include("item 1 allows at most 5 pcs")
    end
  end

  describe "view generation order" do
    it "produces the same public and support views in either order" do
      public_first = contract.call(input)
      public_first_public = public_first.public_errors(locale: :pl)
      public_first_support = public_first.support_errors(locale: :pl)

      support_first = contract.call(input)
      support_first_support = support_first.support_errors(locale: :pl)
      support_first_public = support_first.public_errors(locale: :pl)

      expect(public_first_public.to_h).to eql(support_first_public.to_h)
      expect(public_first_support.to_h).to eql(support_first_support.to_h)
      expect(public_first.errors.to_h).to eql(support_first.errors.to_h)
    end

    it "produces the same views when both are generated from one result" do
      public_first = result
      public_view = public_first.public_errors(locale: :pl)
      support_view = public_first.support_errors(locale: :pl)

      internal_first = contract.call(input)
      support_first_view = internal_first.support_errors(locale: :pl)
      public_second_view = internal_first.public_errors(locale: :pl)

      expect(public_view.to_h).to eql(public_second_view.to_h)
      expect(support_view.to_h).to eql(support_first_view.to_h)
      expect(result.errors.to_h).to eql(internal_first.errors.to_h)
    end
  end

  describe "an inline policy" do
    it "can be given per view without changing the configured one" do
      view = result.public_errors(
        visible_tokens: %i[limit unit],
        public_tokens: {limit: 2, unit: "pcs"}
      )

      message = view.to_a.last
      expect(message.text).to include("at most 2 pcs")
      expect(result.public_errors.to_a.last.text).to include("at most 5 pcs")
    end
  end
end


RSpec.describe Dry::Validation::DisclosurePolicy do
  subject(:policy) do
    described_class.new(
      visible_tokens: %i[limit],
      public_tokens: {limit: 5},
      public_meta: {code: "PUBLIC-CODE"},
      public_rules: {toddler: "count_limit"},
      withheld_values: ["HIDDEN-VALUE"]
    )
  end

  it "withholds the original values while exposing approved values" do
    expect(policy.token_visible?(:limit)).to be(true)
    expect(policy.token_visible?(:internal_code)).to be(false)
    expect(policy.public_token_value(:internal_code, "CONF-8842")).to eql("[redacted]")
    expect(policy.rule_visible?(:toddler)).to be(true)
    expect(policy.meta_visible?(:rule_id)).to be(false)
  end

  it "scrubs withheld values from text" do
    text = "limit 5 for HIDDEN-VALUE under toddler"

    expect(policy.public_text(text, params: {limit: 5, internal_code: "CONF-8842"})).to eql(
      "limit 5 for [redacted] under toddler"
    )
  end

  it "removes confidential keys from nested metadata" do
    meta = {
      rule_id: "INTERNAL-RULE-ZX9",
      code: "INTERNAL-CODE",
      nested: {internal_code: "CONF-8842", label: "visible"}
    }

    expect(policy.public_meta_hash(meta)).to eql(
      code: "PUBLIC-CODE",
      nested: {label: "visible"}
    )
  end

  it "never publishes confidential marker values in a public text" do
    text = "INTERNAL-RULE-ZX9 CONF-8842"

    expect(policy.public_text(text, params: {}, meta: {rule_id: "INTERNAL-RULE-ZX9", internal_code: "CONF-8842"}))
      .to eql("[redacted] [redacted]")
  end
end
