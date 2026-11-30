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

    def test_safe_load
      assert_equal %w[a b], Psych.safe_load("- a\n- b")
    end

    def test_safe_load_raises_on_bad_input
      assert_raise(Psych::SyntaxError) { Psych.safe_load("--- `") }
    end

    def test_type_observer_is_off_by_default
      assert_equal 42, Psych.safe_load("--- 42\n")
      assert_equal 42, Psych.safe_load("--- 42\n", type_observer: nil)
    end

    def test_type_observer_reports_explicit_and_implicit_types
      decisions = observe_type_decisions do |observer|
        Psych.safe_load(<<~YAML, permitted_classes: [Date, Symbol], type_observer: observer)
          ---
          when: 2024-01-02
          name: plain string
          kind: !ruby/symbol foo
        YAML
      end

      date = decisions.find { |d| d.type_code == 'Date' }
      symbol = decisions.find { |d| d.type_code == 'Symbol' }

      refute_nil date
      refute date.explicit?
      assert date.accepted?
      assert_equal :implicit_scalar, date.reason

      refute_nil symbol
      assert symbol.explicit?
      assert symbol.accepted?
      assert_equal :explicit_tag, symbol.reason

      strings = decisions.select { |d| d.type_code == 'String' }
      refute_empty strings
      assert(strings.all? { |d| !d.explicit? && d.accepted? })
    end

    def test_type_observer_matches_actual_ruby_types
      yaml = <<~YAML
        ---
        when: 2024-01-02
        name: plain string
        kind: !ruby/symbol foo
      YAML

      result = nil
      decisions = observe_type_decisions do |observer|
        result = Psych.safe_load(yaml, permitted_classes: [Date, Symbol], type_observer: observer)
      end

      by_type = decisions.group_by(&:type_code)
      assert_equal Date, result['when'].class
      assert by_type.key?('Date')
      assert_equal String, result['name'].class
      assert by_type.key?('String')
      assert_equal Symbol, result['kind'].class
      assert by_type.key?('Symbol')
    end

    def test_type_observer_reports_rejection_once_without_payload
      decisions = observe_type_decisions do |observer|
        assert_raise(Psych::DisallowedClass) do
          Psych.safe_load("--- !ruby/object:Object {}\n", type_observer: observer)
        end
      end

      rejected = decisions.select { |d| !d.accepted? }
      assert_equal 1, rejected.length
      assert_equal 'Object', rejected.first.type_code
      assert rejected.first.explicit?
      assert_equal :disallowed_class, rejected.first.reason

      decisions.each do |decision|
        refute_includes decision.to_h.values, '!ruby/object:Object {}'
        refute_includes decision.inspect, '!ruby/object:Object {}'
      end
    end

    def test_type_observer_ignores_observability_errors
      result = Psych.safe_load("--- 42\n", type_observer: ->(_decision) { raise 'observer failed' })
      assert_equal 42, result
    end

    def test_type_observer_does_not_report_internal_range_scalars
      decisions = observe_type_decisions do |observer|
        result = Psych.safe_load("--- !ruby/range '1..3'\n", permitted_classes: [Range], type_observer: observer)
        assert_equal 1..3, result
      end

      assert_equal 1, decisions.length
      assert_equal 'Range', decisions.first.type_code
      assert decisions.first.explicit?
    end

    private

    def observe_type_decisions
      decisions = []
      yield ->(decision) { decisions << decision }
      decisions
    end

    def cycle object, permitted_classes: []
      Psych.safe_load(Psych.dump(object), permitted_classes: permitted_classes)
    end

    def assert_safe_cycle object, permitted_classes: []
      other = cycle object, permitted_classes: permitted_classes
      assert_equal object, other
    end
  end
end
