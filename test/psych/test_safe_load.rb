# frozen_string_literal: true
require 'psych/helper'

module Psych
  class TestSafeLoad < TestCase
    def setup
      @orig_verbose, $VERBOSE = $VERBOSE, nil
    end

    def teardown
      $VERBOSE = @orig_verbose
    end

    class Foo; end

    [1, 2.2, {}, [], "foo"].each do |obj|
      define_method(:"test_basic_#{obj.class}") do
        assert_safe_cycle obj
      end
    end

    def test_raises_when_alias_found_if_alias_parsing_not_enabled
      yaml_with_aliases = <<~YAML
        ---
        a: &ABC
          k1: v1
          k2: v2
        b: *ABC
      YAML

      assert_raise(Psych::AliasesNotEnabled) do
        Psych.safe_load(yaml_with_aliases)
      end
    end

    def test_aliases_are_parsed_when_alias_parsing_is_enabled
      yaml_with_aliases = <<~YAML
        ---
        a: &ABC
          k1: v1
          k2: v2
        b: *ABC
      YAML

      result = Psych.safe_load(yaml_with_aliases, aliases: true)
      assert_same result.fetch("a"), result.fetch("b")
    end

    def test_permitted_symbol
      yml = Psych.dump :foo
      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load yml
      end
      assert_equal(
        :foo,
        Psych.safe_load(
          yml,
          permitted_classes: [Symbol],
          permitted_symbols: [:foo]
        )
      )
    end

    def test_symbol
      assert_raise(Psych::DisallowedClass) do
        assert_safe_cycle :foo
      end
      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load '--- !ruby/symbol foo', permitted_classes: []
      end

      assert_safe_cycle :foo, permitted_classes: [Symbol]
      assert_safe_cycle :foo, permitted_classes: %w{ Symbol }
      assert_equal :foo, Psych.safe_load('--- !ruby/symbol foo', permitted_classes: [Symbol])
    end

    def test_encoding
      yaml = "--- !ruby/encoding UTF-8\n"
      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load yaml
      end
      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load yaml, permitted_classes: []
      end

      assert_equal Encoding::UTF_8, Psych.safe_load(yaml, permitted_classes: [Encoding])
      assert_equal Encoding::UTF_8, Psych.safe_load(yaml, permitted_classes: %w{ Encoding })
    end

    def test_foo
      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load '--- !ruby/object:Foo {}', permitted_classes: [Foo]
      end

      assert_raise(Psych::DisallowedClass) do
        assert_safe_cycle Foo.new
      end
      assert_kind_of(Foo, Psych.safe_load(Psych.dump(Foo.new), permitted_classes: [Foo]))
    end

    X = Struct.new(:x)
    def test_struct_depends_on_sym
      assert_safe_cycle(X.new, permitted_classes: [X, Symbol])
      assert_raise(Psych::DisallowedClass) do
        cycle X.new, permitted_classes: [X]
      end
    end

    def test_anon_struct
      assert Psych.safe_load(<<-eoyml, permitted_classes: [Struct, Symbol])
--- !ruby/struct
  foo: bar
                      eoyml

      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load(<<-eoyml, permitted_classes: [Struct])
--- !ruby/struct
  foo: bar
                      eoyml
      end

      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load(<<-eoyml, permitted_classes: [Symbol])
--- !ruby/struct
  foo: bar
                      eoyml
      end
    end

    D = Data.define(:d) unless RUBY_VERSION < "3.2"

    def test_data_depends_on_sym
      omit "Data requires ruby >= 3.2" if RUBY_VERSION < "3.2"
      assert_safe_cycle(D.new(nil), permitted_classes: [D, Symbol])
      assert_raise(Psych::DisallowedClass) do
        cycle D.new(nil), permitted_classes: [D]
      end
    end

    def test_anon_data
      omit "Data requires ruby >= 3.2" if RUBY_VERSION < "3.2"
      assert Psych.safe_load(<<-eoyml, permitted_classes: [Data, Symbol])
--- !ruby/data
  foo: bar
      eoyml

      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load(<<-eoyml, permitted_classes: [Data])
--- !ruby/data
  foo: bar
        eoyml
      end

      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load(<<-eoyml, permitted_classes: [Symbol])
--- !ruby/data
  foo: bar
        eoyml
      end
    end

    def test_safe_load_default_fallback
      assert_nil Psych.safe_load("")
    end

    class ApprovalValue
      @allocations = 0

      class << self
        attr_accessor :allocations
      end

      attr_accessor :label

      def self.allocate
        self.allocations += 1
        super
      end

      def initialize label
        @label = label
        self.class.allocations += 1
      end

      def init_with coder
        @label = coder['label']
      end
    end

    # A document where both entries refer to the same object, so a permitted
    # load reconstructs exactly one instance and reuses it through an alias.
    def shared_approval_yaml
      @shared_approval_yaml ||= begin
        value = ApprovalValue.new('shared')
        Psych.dump('first' => value, 'second' => value)
      end
    end

    def test_class_approver_allows_the_requested_class_for_one_load
      yaml = shared_approval_yaml
      ApprovalValue.allocations = 0
      seen = []
      result = Psych.safe_load(
        yaml,
        aliases: true,
        class_approver: ->(klass) { seen << klass; true }
      )

      assert_kind_of ApprovalValue, result['first']
      assert_same result['first'], result['second']
      assert_equal [ApprovalValue], seen
      assert_equal 1, ApprovalValue.allocations
    end

    def test_class_approver_rejection_never_constructs
      yaml = shared_approval_yaml
      ApprovalValue.allocations = 0

      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load(yaml, aliases: true,
                        class_approver: ->(klass) { false })
      end
      assert_equal 0, ApprovalValue.allocations

      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load(yaml, aliases: true)
      end
      assert_equal 0, ApprovalValue.allocations
    end

    def test_class_approval_is_not_reused_across_loads
      yaml = shared_approval_yaml
      ApprovalValue.allocations = 0

      result = Psych.safe_load(yaml, aliases: true,
                               class_approver: ->(klass) { true })
      assert_same result['first'], result['second']
      assert_equal 1, ApprovalValue.allocations

      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load(yaml, aliases: true)
      end
      assert_equal 1, ApprovalValue.allocations
    end

    def test_class_approval_is_isolated_for_interleaved_loads
      yaml = shared_approval_yaml
      ApprovalValue.allocations = 0
      nested_error = nil

      result = Psych.safe_load(yaml, aliases: true,
        class_approver: ->(klass) {
          begin
            Psych.safe_load(yaml, aliases: true)
          rescue Psych::DisallowedClass => error
            nested_error = error
          end
          true
        })

      assert_kind_of ApprovalValue, result['first']
      assert_same result['first'], result['second']
      assert_kind_of Psych::DisallowedClass, nested_error
      assert_equal 1, ApprovalValue.allocations
    end

    def test_class_approver_failure_falls_back_to_safe_rules
      yaml = shared_approval_yaml
      ApprovalValue.allocations = 0

      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load(yaml, aliases: true,
                        class_approver: ->(klass) { raise 'approver exploded' })
      end
      assert_equal 0, ApprovalValue.allocations
    end

    def test_unresolvable_class_is_denied_before_approval
      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load("--- !ruby/object:DoesNotExist {}\n",
                        class_approver: ->(klass) { flunk 'approver was called' })
      end
    end

    def test_ordinary_config_load_succeeds_after_approver_failure
      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load(shared_approval_yaml, aliases: true,
                        class_approver: ->(klass) { raise 'approver exploded' })
      end

      result = Psych.safe_load(<<~YAML)
        name: config
        count: 3
        enabled: true
        items:
          - alpha
          - beta
      YAML

      assert_equal(
        {
          'name' => 'config',
          'count' => 3,
          'enabled' => true,
          'items' => ['alpha', 'beta']
        },
        result
      )
      assert_kind_of Hash, result
      assert_kind_of Array, result['items']
    end

    def test_explicit_permitted_classes_bypass_the_approver
      seen = []
      result = Psych.safe_load(
        Psych.dump(ApprovalValue.new('direct')),
        permitted_classes: [ApprovalValue],
        class_approver: ->(klass) { seen << klass; false }
      )

      assert_kind_of ApprovalValue, result
      assert_equal 'direct', result.label
      assert_empty seen
    end

    def test_class_approver_receives_the_actual_class
      received = nil
      Psych.safe_load(
        Psych.dump(ApprovalValue.new('typed')),
        class_approver: ->(klass) { received = klass; true }
      )

      assert_same ApprovalValue, received
    end

    def test_class_approver_works_through_load
      result = Psych.load(
        Psych.dump(ApprovalValue.new('via load')),
        class_approver: ->(klass) { klass == ApprovalValue }
      )

      assert_kind_of ApprovalValue, result
      assert_equal 'via load', result.label
    end

    def test_explicit_symbol_permission_bypasses_the_approver
      seen = []
      result = Psych.safe_load(
        '--- :foo',
        permitted_classes: [Symbol],
        permitted_symbols: [:foo],
        class_approver: ->(klass) { seen << klass; false }
      )

      assert_equal :foo, result
      assert_empty seen
    end

    def test_class_approver_governs_symbols_without_explicit_permission
      assert_raise(Psych::DisallowedClass) do
        Psych.safe_load('--- :foo', class_approver: ->(klass) { false })
      end

      seen = []
      result = Psych.safe_load(
        '--- :foo',
        class_approver: ->(klass) { seen << klass; true }
      )

      assert_equal :foo, result
      assert_equal [Symbol], seen
    end

    def test_standard_scalars_and_mappings_skip_the_approver
      seen = []
      result = Psych.safe_load(
        "---\nlist: [1, 2.0, true]\ntext: plain\n",
        class_approver: ->(klass) { seen << klass; true }
      )

      assert_equal(
        { 'list' => [1, 2.0, true], 'text' => 'plain' },
        result
      )
      assert_empty seen
    end

    def test_safe_load
      assert_equal %w[a b], Psych.safe_load("- a\n- b")
    end

    def test_safe_load_raises_on_bad_input
      assert_raise(Psych::SyntaxError) { Psych.safe_load("--- `") }
    end

    private

    def cycle object, permitted_classes: []
      Psych.safe_load(Psych.dump(object), permitted_classes: permitted_classes)
    end

    def assert_safe_cycle object, permitted_classes: []
      other = cycle object, permitted_classes: permitted_classes
      assert_equal object, other
    end
  end
end
