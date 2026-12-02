# frozen_string_literal: true

require_relative "common"

describe "Sanitize publish purposes" do
  make_my_diffs_pretty!
  parallelize_me!

  # A single local article containing a normal style rule, a recursively nested
  # conditional rule, and inline declarations.
  ARTICLE = %[
    <style>
      .article { color: red; width: 10px; }
      @media (min-width: 1px) {
        .article .nested { color: blue; width: 20px; }
      }
    </style>
    <p style="color: green; width: 30px;">hello</p>
  ].strip

  BASE_CONFIG = {
    elements: %w[style p],
    attributes: {"p" => ["style"]},

    css: {
      at_rules_with_styles: %w[media],
      properties: %w[color width]
    },

    purposes: {
      summary: {css: {properties: %w[color]}},
      full:    {css: {properties: %w[width]}}
    }
  }

  describe "per-purpose CSS allowlists" do
    before do
      @sanitizer = Sanitize.new(BASE_CONFIG)
    end

    it "keeps only the summary purpose's allowed declarations" do
      _(@sanitizer.fragment(ARTICLE, purpose: :summary)).must_equal %[
    <style>
      .article { color: red;  }
      @media (min-width: 1px) {
        .article .nested { color: blue;  }
      }
    </style>
    <p style="color: green; ">hello</p>
    ].strip
    end

    it "keeps only the full purpose's allowed declarations" do
      _(@sanitizer.fragment(ARTICLE, purpose: :full)).must_equal %[
    <style>
      .article {  width: 10px; }
      @media (min-width: 1px) {
        .article .nested {  width: 20px; }
      }
    </style>
    <p style=" width: 30px;">hello</p>
    ].strip
    end

    it "applies each purpose's rules to nested conditional rules" do
      output = @sanitizer.fragment(ARTICLE, purpose: :summary)

      _(output).must_include ".article .nested { color: blue;  }"
      _(output).wont_include "width: 20px"

      output = @sanitizer.fragment(ARTICLE, purpose: :full)

      _(output).must_include ".article .nested {  width: 20px; }"
      _(output).wont_include "color: blue"
    end

    it "produces identical output when a purpose is published again after another purpose" do
      first  = @sanitizer.fragment(ARTICLE, purpose: :summary)
      _(@sanitizer.fragment(ARTICLE, purpose: :full)).wont_equal first
      second = @sanitizer.fragment(ARTICLE, purpose: :summary)

      _(second).must_equal first
    end

    it "leaves the base config's output unchanged when no purpose is given" do
      _(@sanitizer.fragment(ARTICLE)).must_equal ARTICLE
      _(Sanitize.fragment(ARTICLE, BASE_CONFIG)).must_equal ARTICLE
    end

    it "raises for an unknown purpose" do
      _(proc { @sanitizer.fragment(ARTICLE, purpose: :nope) })
        .must_raise Sanitize::Config::Error
    end
  end

  describe "per-purpose transformers" do
    it "re-sanitizes a transformer-produced inline declaration against the current purpose" do
      seen_purposes = []

      # The summary transformer adds `width`, which is only an allowed
      # declaration in the full purpose.
      summary_transformer = lambda do |env|
        next unless env[:node_name] == "p"

        seen_purposes << env[:purpose]
        env[:node]["style"] = "#{env[:node]["style"]} width: 5px;"
      end

      config = Sanitize::Config.merge(BASE_CONFIG,
        purposes: {
          summary: {
            css: {properties: %w[color]},
            transformers: [summary_transformer]
          },
          full: {css: {properties: %w[width]}}
        })

      sanitizer = Sanitize.new(config)
      input = '<p style="color: green;">hi</p>'

      # The injected `width` declaration is not allowed in the summary, so the
      # final effective declarations contain only `color`.
      summary_output = sanitizer.fragment(input, purpose: :summary)
      _(summary_output).must_equal '<p style="color: green; ">hi</p>'

      # The full purpose strips `color`, leaving the style attribute empty.
      full_output = sanitizer.fragment(input, purpose: :full)
      _(full_output).must_equal "<p>hi</p>"

      # Re-publishing the summary is unaffected by the intervening full run.
      _(sanitizer.fragment(input, purpose: :summary)).must_equal summary_output

      # The callback observed the active purpose on each call, and the
      # summary-only transformer never ran during the full run.
      _(seen_purposes).must_equal [:summary, :summary]
    end

    it "re-sanitizes a transformer-produced stylesheet declaration against the current purpose" do
      # The full transformer rewrites the stylesheet to include `color`, which
      # is only an allowed declaration in the summary purpose.
      full_transformer = lambda do |env|
        next unless env[:node_name] == "style"

        env[:node].content = ".x { color: red; width: 7px; }"
      end

      config = Sanitize::Config.merge(BASE_CONFIG,
        purposes: {
          summary: {css: {properties: %w[color]}},
          full: {
            css: {properties: %w[width]},
            transformers: [full_transformer]
          }
        })

      sanitizer = Sanitize.new(config)
      input = "<style>.x { color: red; width: 7px; }</style>"

      _(sanitizer.fragment(input, purpose: :summary))
        .must_equal "<style>.x { color: red;  }</style>"

      _(sanitizer.fragment(input, purpose: :full))
        .must_equal "<style>.x {  width: 7px; }</style>"
    end

    it "exposes nil as the purpose to transformers when no purpose is given" do
      observed = []
      transformer = proc { |env| observed << env[:purpose] if env[:node].element? }

      Sanitize.fragment("<p>hi</p>",
        elements: %w[p], transformers: transformer)

      _(observed).wont_be_empty
      _(observed.uniq).must_equal [nil]
    end

    it "inherits the base config's transformers unless a purpose overrides them" do
      calls = []
      base_transformer = proc { |env| calls << env[:purpose] if env[:node].element? }

      config = Sanitize::Config.merge(BASE_CONFIG,
        transformers: [base_transformer])

      sanitizer = Sanitize.new(config)
      sanitizer.fragment(ARTICLE, purpose: :summary)
      sanitizer.fragment(ARTICLE)

      _(calls).must_include :summary
      _(calls).must_include nil
    end
  end
end
