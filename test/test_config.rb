# frozen_string_literal: true

require_relative "common"

describe "Config" do
  make_my_diffs_pretty!
  parallelize_me!

  def verify_deeply_frozen(config)
    _(config).must_be :frozen?

    if Hash === config
      config.each_value { |v| verify_deeply_frozen(v) }
    elsif Set === config || Array === config
      config.each { |v| verify_deeply_frozen(v) }
    end
  end

  it "built-in configs should be deeply frozen" do
    verify_deeply_frozen Sanitize::Config::DEFAULT
    verify_deeply_frozen Sanitize::Config::BASIC
    verify_deeply_frozen Sanitize::Config::RELAXED
    verify_deeply_frozen Sanitize::Config::RESTRICTED
  end

  describe ".freeze_config" do
    it "should deeply freeze and return a configuration Hash" do
      a = {one: {one_one: [0, "1", :a], one_two: false, one_three: Set.new([:a, :b, :c])}}
      b = Sanitize::Config.freeze_config(a)

      _(b).must_be_same_as a
      verify_deeply_frozen a
    end
  end

  describe ".merge" do
    it "should deeply merge a configuration Hash" do
      # Freeze to ensure that we get an error if either Hash is modified.
      a = Sanitize::Config.freeze_config({one: {one_one: [0, "1", :a], one_two: false, one_three: Set.new([:a, :b, :c])}})
      b = Sanitize::Config.freeze_config({one: {one_two: true, one_three: 3}, two: 2})

      c = Sanitize::Config.merge(a, b)

      _(c).wont_be_same_as a
      _(c).wont_be_same_as b

      _(c).must_equal(
        one: {
          one_one: [0, "1", :a],
          one_two: true,
          one_three: 3
        },

        two: 2
      )

      _(c[:one]).wont_be_same_as a[:one]
      _(c[:one][:one_one]).wont_be_same_as a[:one][:one_one]
    end

    it "should raise an ArgumentError if either argument is not a Hash" do
      _(proc { Sanitize::Config.merge("foo", {}) }).must_raise ArgumentError
      _(proc { Sanitize::Config.merge({}, "foo") }).must_raise ArgumentError
    end
  end

  describe ".for_purpose" do
    before do
      @config = Sanitize::Config.freeze_config(
        elements: %w[p],
        css: {properties: %w[color width]},
        purposes: {
          summary: {css: {properties: %w[color]}},
          full: {
            css: {properties: %w[width], at_rules_with_styles: %w[media]}
          }
        }
      )
    end

    it "should return an isolated copy of the base config when no purpose is given" do
      resolved = Sanitize::Config.for_purpose(@config)

      _(resolved).wont_be_same_as @config
      _(resolved[:elements]).must_equal %w[p]
      _(resolved[:css][:properties]).must_equal %w[color width]
    end

    it "should deeply merge the purpose config on top of the base config" do
      summary = Sanitize::Config.for_purpose(@config, :summary)

      _(summary[:elements]).must_equal %w[p]
      _(summary[:css][:properties]).must_equal Set.new(%w[color])
    end

    it "should not let one purpose share resolved settings with another purpose" do
      summary = Sanitize::Config.for_purpose(@config, :summary)
      full = Sanitize::Config.for_purpose(@config, :full)

      _(summary[:css]).wont_be_same_as full[:css]
      _(summary[:css][:properties]).wont_be_same_as full[:css][:properties]
      _(summary[:css][:properties]).must_equal Set.new(%w[color])
      _(full[:css][:properties]).must_equal Set.new(%w[width])
      _(full[:css][:at_rules_with_styles]).must_equal Set.new(%w[media])
    end

    it "should omit the purpose map from a resolved purpose" do
      _(Sanitize::Config.for_purpose(@config, :summary)).wont_include :purposes
    end

    it "should raise for an unknown purpose" do
      _(proc { Sanitize::Config.for_purpose(@config, :nope) })
        .must_raise Sanitize::Config::Error
    end
  end

  describe ".purpose?" do
    it "should report whether a purpose is defined" do
      config = {purposes: {summary: {}}}

      _(Sanitize::Config.purpose?(config, :summary)).must_equal true
      _(Sanitize::Config.purpose?(config, :full)).must_equal false
      _(Sanitize::Config.purpose?({}, :summary)).must_equal false
    end
  end
end
