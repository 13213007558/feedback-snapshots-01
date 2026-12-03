# frozen_string_literal: false
require 'test/unit'
require 'uri'

class URI::TestSchemeScope < Test::Unit::TestCase
  # Global registration of the "widget" scheme.
  class GlobalWidget < URI::Generic
    COMPONENT = [
      :scheme,
      :userinfo, :host, :port,
      :path,
      :query,
      :fragment
    ].freeze

    def self.build(args, scope = nil)
      tmp = URI::Util.make_components_hash(self, args)
      tmp[:query] = tmp[:query] ? "#{tmp[:query]}&global=1" : 'global=1'
      super(tmp, scope)
    end
  end

  # Local registration that adds its own query flag through build.
  class LocalWidget < URI::Generic
    COMPONENT = [
      :scheme,
      :userinfo, :host, :port,
      :path,
      :query,
      :fragment
    ].freeze

    def self.build(args, scope = nil)
      tmp = URI::Util.make_components_hash(self, args)
      tmp[:query] = tmp[:query] ? "#{tmp[:query]}&local=1" : 'local=1'
      super(tmp, scope)
    end
  end

  # Local registration that rejects paths containing a space.
  class StrictWidget < URI::Generic
    COMPONENT = [
      :scheme,
      :userinfo, :host, :port,
      :path,
      :query,
      :fragment
    ].freeze

    def check_path(v)
      ret = super
      if v && v.include?(' ')
        raise URI::InvalidComponentError, "strict widget rejects spaces: #{v}"
      end
      ret
    end
  end

  def setup
    URI.register_scheme('WIDGET', GlobalWidget)
    @outer = URI.scheme_scope
    @outer.register_scheme('WIDGET', LocalWidget)
    @inner = URI.scheme_scope
    @inner.register_scheme('WIDGET', StrictWidget)
  end

  def teardown
    URI.const_get(:Schemes).send(:remove_const, :WIDGET)
  end

  def uri_to_ary(uri)
    uri.class.component.collect {|c| uri.send(c)}
  end

  def test_global_and_local_registrations_coexist
    assert_equal(GlobalWidget, URI.parse('widget://widget.test/a').class)
    assert_equal(LocalWidget, @outer.parse('widget://widget.test/a').class)
    assert_equal(StrictWidget, @inner.parse('widget://widget.test/a').class)

    assert_equal(GlobalWidget, URI.scheme_list['WIDGET'])
    assert_equal(LocalWidget, @outer.scheme_list['WIDGET'])
    assert_equal(['WIDGET'], @outer.scheme_list.keys)
    assert_equal(['WIDGET'], @inner.scheme_list.keys)

    # The same scheme is visibly different through the three classes.
    assert_equal('global=1', GlobalWidget.build(host: 'widget.test', path: '/a').query)
    assert_equal('local=1', @outer.build('widget', host: 'widget.test', path: '/a').query)
    assert_raise(URI::InvalidComponentError) do
      @inner.build('widget', host: 'widget.test', path: '/a b')
    end
    assert_equal(nil, @outer.parse('widget://widget.test/a').query)
  end

  def test_build_uses_scope_registration
    uri = @outer.build('widget', host: 'widget.test', path: '/a')
    assert_equal(LocalWidget, uri.class)
    assert_equal(@outer, uri.scheme_scope)
    assert_equal('local=1', uri.query)

    uri = @inner.build(StrictWidget, host: 'widget.test', path: '/a')
    assert_equal(StrictWidget, uri.class)
    assert_equal(@inner, uri.scheme_scope)

    assert_raise(URI::InvalidComponentError) do
      @inner.build('widget', host: 'widget.test', path: '/a b')
    end
  end

  def test_dup_keeps_scope_and_derivation_rules
    outer_uri = @outer.parse('widget://widget.test/a/b')

    copy = outer_uri.dup
    assert_equal(LocalWidget, copy.class)
    assert_equal(@outer, copy.scheme_scope)
    assert_equal(outer_uri.to_s, copy.to_s)

    merged = outer_uri.merge('c')
    assert_equal(LocalWidget, merged.class)
    assert_equal(@outer, merged.scheme_scope)
    assert_equal('widget://widget.test/a/c', merged.to_s)

    joined = outer_uri.merge('//other.test/d')
    assert_equal(LocalWidget, joined.class)
    assert_equal(@outer, joined.scheme_scope)
  end

  def test_relative_derivation_uses_the_objects_scope
    outer_uri = @outer.parse('widget://widget.test/a/b')

    target = @outer.parse('widget://widget.test/a/d')
    relative = outer_uri.route_to(target)
    assert_equal(LocalWidget, relative.class)
    assert_equal(@outer, relative.scheme_scope)
    assert_equal('d', relative.to_s)

    other = outer_uri.route_from(target)
    assert_equal(LocalWidget, other.class)
    assert_equal('b', other.to_s)

    relative = outer_uri.route_to('widget://widget.test/a/e')
    assert_equal(LocalWidget, relative.class)
    assert_equal('e', relative.to_s)
    assert_equal(@outer, relative.scheme_scope)

    different_origin = outer_uri.route_to('widget://elsewhere.test/z')
    assert_equal(LocalWidget, different_origin.class)
    assert_equal('//elsewhere.test/z', different_origin.to_s)
    assert_equal(@outer, different_origin.scheme_scope)
  end

  def test_global_objects_keep_generic_relative_class
    uri = URI.parse('widget://widget.test/a/b')
    assert_equal(GlobalWidget, uri.class)
    assert_nil(uri.scheme_scope)

    relative = uri.route_to('widget://widget.test/a/d')
    assert_equal(URI::Generic, relative.class)
    assert_nil(relative.scheme_scope)
  end

  def test_merge_with_string_uses_the_objects_scope
    outer_uri = @outer.parse('widget://widget.test/a/b')
    merged = outer_uri.merge('widget://widget.test/a/c')
    assert_equal(LocalWidget, merged.class)
    assert_equal('widget://widget.test/a/c', merged.to_s)
    assert_equal(@outer, merged.scheme_scope)
  end

  def test_nested_use_restores_previous_scope
    outer_uri = @outer.parse('widget://widget.test/a/b')

    @inner.use do
      assert_equal(StrictWidget, URI.parse('widget://widget.test/a').class)
      assert_equal(@inner, URI.current_scheme_scope)

      # A URI created outside keeps its own construction rules here.
      assert_equal(LocalWidget, outer_uri.merge('c').class)
      assert_equal(@outer, outer_uri.merge('c').scheme_scope)
      assert_equal(LocalWidget, outer_uri.route_to('widget://widget.test/a/z').class)

      assert_raise(URI::InvalidComponentError) do
        StrictWidget.new('widget', nil, 'widget.test', nil, nil,
                         '/bad path', nil, nil, nil,
                         URI::RFC3986_PARSER, true, @inner)
      end

      assert_equal(LocalWidget, outer_uri.merge('d').class)
    end

    assert_nil(URI.current_scheme_scope)
    assert_equal(LocalWidget, outer_uri.merge('e').class)
    assert_equal('widget://widget.test/a/e', outer_uri.merge('e').to_s)
    assert_equal(LocalWidget, outer_uri.route_to('widget://widget.test/a/f').class)
    assert_equal(LocalWidget, @outer.parse('widget://widget.test/g').class)
    assert_equal(GlobalWidget, URI.parse('widget://widget.test/h').class)
  end

  def test_inner_scope_build_error_leaves_outer_objects_intact
    outer_uri = @outer.parse('widget://widget.test/a/b?keep=1')
    before = uri_to_ary(outer_uri)

    assert_raise(URI::InvalidComponentError) do
      @inner.use do
        @inner.build('widget', host: 'widget.test', path: '/bad path')
      end
    end

    assert_equal(before, uri_to_ary(outer_uri))
    assert_equal(LocalWidget, outer_uri.class)
    assert_equal(@outer, outer_uri.scheme_scope)

    merged = outer_uri.merge('c')
    assert_equal(LocalWidget, merged.class)
    assert_equal('widget://widget.test/a/c', merged.to_s)
    assert_equal(@outer, merged.scheme_scope)

    assert_equal(LocalWidget, outer_uri.dup.class)
    assert_equal(LocalWidget, outer_uri.route_to('widget://widget.test/a/d').class)
  end

  def test_uri_for_inside_scope_uses_scope_registration
    @outer.use do
      uri = URI.for('widget', nil, 'widget.test', nil, nil, '/a', nil, nil, nil)
      assert_equal(LocalWidget, uri.class)
      assert_equal(@outer, uri.scheme_scope)
    end
  end

  def test_scope_parser_is_used_for_parsing
    parser = URI::RFC2396_Parser.new
    scope = URI.scheme_scope(parser)
    scope.register_scheme('WIDGET', LocalWidget)

    uri = scope.parse('widget://widget.test/a')
    assert_equal(LocalWidget, uri.class)
    assert_equal(parser, uri.parser)

    merged = uri.merge('b')
    assert_equal(parser, merged.parser)
    assert_equal(LocalWidget, merged.class)
  end

  def test_scoped_parse_does_not_pollute_global_registration
    @outer.use do
      assert_equal(LocalWidget, URI.parse('widget://widget.test/a').class)
      assert_equal(LocalWidget, URI.join('widget://widget.test/a/', 'b').class)
    end

    assert_equal(GlobalWidget, URI.parse('widget://widget.test/a').class)
    assert_equal(GlobalWidget, URI.join('widget://widget.test/a/', 'b').class)
    assert_equal(['HTTP', 'HTTPS', 'FILE', 'FTP', 'LDAP', 'LDAPS', 'MAILTO', 'WIDGET', 'WS', 'WSS'].sort,
                 URI.scheme_list.keys.sort)
  end

  def test_scope_with_block_returns_value
    result = URI.scheme_scope do |scope|
      scope.register_scheme('WIDGET', LocalWidget)
      scope.parse('widget://widget.test/a')
    end
    assert_equal(LocalWidget, result.class)
    assert_nil(URI.current_scheme_scope)
  end

  def test_duplicated_scope_has_independent_registry
    copy = @outer.dup
    copy.register_scheme('WIDGET', StrictWidget)

    assert_equal(LocalWidget, @outer.parse('widget://widget.test/a').class)
    assert_equal(StrictWidget, copy.parse('widget://widget.test/a').class)
    assert_equal(StrictWidget, copy.parse('widget://widget.test/a').dup.class)
    assert_equal(LocalWidget, @outer.parse('widget://widget.test/a').dup.class)
  end

  def test_copy_through_marshal_keeps_scope
    outer_uri = @outer.parse('widget://widget.test/a/b')
    copy = Marshal.load(Marshal.dump(outer_uri))
    assert_equal(LocalWidget, copy.class)
    assert_equal(@outer.scheme_list, copy.scheme_scope.scheme_list)
    assert_equal(LocalWidget, copy.merge('c').class)
    assert_equal('widget://widget.test/a/c', copy.merge('c').to_s)
  end

  def test_unregistered_scheme_falls_back_to_generic_in_scope
    uri = @outer.parse('other://other.test/a/b')
    assert_equal(URI::Generic, uri.class)
    assert_equal(@outer, uri.scheme_scope)
    assert_equal(URI::Generic, uri.merge('c').class)
    assert_equal('other://other.test/a/c', uri.merge('c').to_s)
  end

  def test_scope_build_supports_specialized_classes
    scope = URI.scheme_scope
    scope.register_scheme('HTTP', URI::HTTP)

    built = scope.build('http', host: 'http.test', path: '/a')
    assert_equal(URI::HTTP, built.class)
    assert_equal(scope, built.scheme_scope)

    parsed = scope.parse('http://http.test/a')
    assert_equal(URI::HTTP, parsed.class)
    assert_equal(scope, parsed.scheme_scope)
    assert_equal(scope, parsed.merge('b').scheme_scope)
  end
end
