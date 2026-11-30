# frozen_string_literal: true
require_relative 'helper'

module Psych
  class TestReleaseSupport < TestCase
    # A configuration object that exposes its own fields through an encoder,
    # the way a handful of release objects provide their serialized fields.
    class ServiceConfig
      attr_reader :name, :token, :region

      def initialize(name:, token:, region:)
        @name = name
        @token = token
        @region = region
      end

      def encode_with(coder)
        coder['name'] = @name
        coder['token'] = @token
        coder['region'] = @region
      end

      def ==(other)
        other.is_a?(ServiceConfig) &&
          name == other.name && token == other.token && region == other.region
      end
    end

    class ScalarConfig
      def encode_with(coder)
        coder.scalar = 'scalar-value'
      end
    end

    def setup
      @shared = { 'region' => 'cn', 'token' => 'shared-secret' }
      @config = {
        'name' => 'release-1',
        'token' => 'top-secret',
        'primary' => @shared,
        'secondary' => @shared,
        'service' => ServiceConfig.new(name: 'api', token: 'svc-secret', region: 'cn'),
        'items' => [
          { 'id' => 1, 'secret' => 'one' },
          { 'id' => 2, 'secret' => 'two' }
        ]
      }
      @fields = {
        'name' => true,
        'primary' => ['region'],
        'secondary' => ['region'],
        'service' => %w[name region],
        'items' => ['id']
      }
    end

    def test_project_keeps_only_selected_fields
      projected = Psych::ReleaseSupport.project(@config, fields: @fields)

      assert_equal %w[name primary secondary service items], projected.keys
      assert_equal({ 'region' => 'cn' }, projected['primary'])
      assert_equal({ 'region' => 'cn' }, projected['secondary'])
      assert_equal({ 'name' => 'api', 'region' => 'cn' }, projected['service'])
      assert_equal([{ 'id' => 1 }, { 'id' => 2 }], projected['items'])
    end

    def test_project_removes_hidden_fields_from_nested_mappings
      projected = Psych::ReleaseSupport.project(@config, fields: @fields)

      refute projected.key?('token')
      refute projected['primary'].key?('token')
      refute projected['service'].key?('token')
      refute projected['items'].first.key?('secret')
    end

    def test_custom_encoder_follows_the_same_rule_as_a_mapping
      mapping = { 'name' => 'api', 'token' => 'svc-secret', 'region' => 'cn' }
      object = ServiceConfig.new(name: 'api', token: 'svc-secret', region: 'cn')

      from_mapping = Psych::ReleaseSupport.project(mapping, fields: %w[name region])
      from_object = Psych::ReleaseSupport.project(object, fields: %w[name region])

      assert_equal(from_mapping, from_object)
      assert_equal({ 'name' => 'api', 'region' => 'cn' }, from_object)
    end

    def test_scalar_encoder_is_passed_through
      assert_equal(
        'scalar-value',
        Psych::ReleaseSupport.project(ScalarConfig.new, fields: true)
      )
    end

    def test_true_keeps_every_field
      projected = Psych::ReleaseSupport.project(@config, fields: true)

      assert_equal('top-secret', projected['token'])
      assert_equal('shared-secret', projected['primary']['token'])
      assert_equal('svc-secret', projected['service']['token'])
    end

    def test_array_shortform_selects_fields
      projected = Psych::ReleaseSupport.project(@config, fields: %w[name token])

      assert_equal({ 'name' => 'release-1', 'token' => 'top-secret' }, projected)
    end

    def test_specification_matches_stringified_keys
      config = { name: 'r', creds: { user: 'u', password: 'p' } }
      projected = Psych::ReleaseSupport.project(
        config,
        fields: { :name => true, :creds => ['user'] }
      )

      assert_equal({ name: 'r', creds: { user: 'u' } }, projected)
    end

    def test_projection_does_not_modify_the_original_object
      before = deep_to_a(@config)
      Psych::ReleaseSupport.project(@config, fields: @fields)

      assert_equal(before, deep_to_a(@config))
      assert_equal(%w[region token], @shared.keys)
      assert_equal('svc-secret', @config['service'].token)
      assert_equal('one', @config['items'].first['secret'])
    end

    def test_projection_works_on_frozen_input
      @config.freeze
      projected = Psych::ReleaseSupport.project(@config, fields: @fields)

      assert_equal(%w[name primary secondary service items], projected.keys)
      assert_predicate @config, :frozen?
    end

    def test_projected_containers_are_not_the_originals
      projected = Psych::ReleaseSupport.project(@config, fields: @fields)

      refute_same @config, projected
      refute_same @shared, projected['primary']
      refute_same @config['items'], projected['items']
    end

    def test_alias_strategy_shares_repeated_reference
      projected = Psych::ReleaseSupport.project(
        @config, fields: @fields, strategy: Psych::ReleaseSupport::Projection::ALIAS
      )

      assert_same projected['primary'], projected['secondary']
    end

    def test_alias_strategy_emits_a_yaml_anchor
      yaml = Psych::ReleaseSupport.publish(@config, fields: @fields)

      assert_match(/&1/, yaml)
      assert_match(/\*1/, yaml)
      refute_match(/token/, yaml)

      loaded = Psych.load(yaml, aliases: true)
      assert_same loaded['primary'], loaded['secondary']
    end

    def test_duplicate_strategy_copies_repeated_reference
      projected = Psych::ReleaseSupport.project(
        @config, fields: @fields, strategy: Psych::ReleaseSupport::Projection::DUPLICATE
      )

      refute_same projected['primary'], projected['secondary']
      assert_equal projected['primary'], projected['secondary']
    end

    def test_duplicate_strategy_emits_no_alias
      yaml = Psych::ReleaseSupport.publish(
        @config, fields: @fields, strategy: Psych::ReleaseSupport::Projection::DUPLICATE
      )

      refute_match(/&/, yaml)
      refute_match(/\*/, yaml)

      loaded = Psych.load(yaml)
      refute_same loaded['primary'], loaded['secondary']
      assert_equal loaded['primary'], loaded['secondary']
    end

    def test_alias_strategy_supports_cyclic_references
      node = { 'name' => 'n', 'secret' => 's' }
      node['self'] = node

      yaml = Psych::ReleaseSupport.publish(node, fields: %w[name self])
      loaded = Psych.load(yaml, aliases: true)

      assert_same loaded, loaded['self']
      refute loaded.key?('secret')
    end

    def test_repeated_encoder_reference_uses_the_selected_strategy
      service = ServiceConfig.new(name: 'api', token: 'svc-secret', region: 'cn')
      config = { 'primary' => service, 'secondary' => service }
      fields = { 'primary' => %w[name region], 'secondary' => %w[name region] }

      aliased = Psych::ReleaseSupport.project(
        config, fields: fields, strategy: Psych::ReleaseSupport::Projection::ALIAS
      )
      assert_same aliased['primary'], aliased['secondary']
      assert_equal({ 'name' => 'api', 'region' => 'cn' }, aliased['primary'])

      duplicated = Psych::ReleaseSupport.project(
        config, fields: fields, strategy: Psych::ReleaseSupport::Projection::DUPLICATE
      )
      refute_same duplicated['primary'], duplicated['secondary']
      assert_equal duplicated['primary'], duplicated['secondary']
      assert_equal 'svc-secret', service.token
    end

    def test_publish_returns_projected_yaml
      yaml = Psych::ReleaseSupport.publish(@config, fields: @fields)
      loaded = Psych.load(yaml, aliases: true)

      assert_equal(%w[name primary secondary service items], loaded.keys)
      refute_match(/top-secret/, yaml)
      refute_match(/svc-secret/, yaml)
    end

    def test_backup_keeps_the_full_configuration
      yaml = Psych::ReleaseSupport.backup(@config)

      assert_match(/top-secret/, yaml)
      assert_match(/svc-secret/, yaml)
      assert_match(/ServiceConfig/, yaml)
    end

    def test_export_publishes_then_backs_up
      result = Psych::ReleaseSupport.export(@config, fields: @fields)

      assert_instance_of Psych::ReleaseSupport::Export, result
      assert_match(/top-secret/, result.backup_yaml)
      refute_match(/top-secret/, result.published_yaml)
      assert_equal(
        Psych::ReleaseSupport.publish(@config, fields: @fields),
        result.published_yaml
      )
      assert_equal Psych::ReleaseSupport.backup(@config), result.backup_yaml
    end

    def test_export_result_is_renderable
      result = Psych::ReleaseSupport.export(@config, fields: @fields)

      assert_equal(%i[published backup], result.to_h.keys)
      assert_equal([result.published_yaml, result.backup_yaml], result.to_a)
      assert_match(/published:/, result.to_s)
      assert_match(/backup:/, result.to_s)
    end

    def test_unknown_strategy_is_rejected
      error = assert_raise(ArgumentError) do
        Psych::ReleaseSupport.project(@config, fields: @fields, strategy: :nope)
      end
      assert_match(/unknown reference strategy/, error.message)
    end

    def test_invalid_specification_is_rejected
      assert_raise(ArgumentError) do
        Psych::ReleaseSupport.project(@config, fields: 42)
      end
    end

    private

    def deep_to_a(object)
      case object
      when Hash
        object.map { |key, value| [key, deep_to_a(value)] }
      when Array
        object.map { |element| deep_to_a(element) }
      else
        object
      end
    end
  end
end
