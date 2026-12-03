# frozen_string_literal: true
require 'test/unit'
require 'uri'
require 'uri/connection_plan'
require 'uri/in_memory_connector'

class URI::TestConnectionPlan < Test::Unit::TestCase
  # Two reserved (RFC 2606, guaranteed never resolvable) names act as the
  # registered in-memory targets.
  API_HOST = 'api.service.test'
  CDN_HOST = 'cdn.service.test'
  API_PORT = 8080
  CDN_PORT = 9090

  def setup
    @connector = URI::InMemoryConnector.new(
      API_HOST => API_PORT,
      CDN_HOST => CDN_PORT,
    )

    @base = "http://#{API_HOST}:#{API_PORT}/v1/resource"

    # One client still on the legacy rules, one migrated to RFC 3986.
    @legacy = URI::ConnectionPlan.new(@base, parser: URI::RFC2396_PARSER)
    @modern = URI::ConnectionPlan.new(@base, parser: URI::RFC3986_PARSER)
  end

  def test_each_plan_retains_its_own_parser
    assert_same(URI::RFC2396_PARSER, @legacy.parser)
    assert_same(URI::RFC3986_PARSER, @modern.parser)
  end

  def test_base_uri_is_absolute_and_pins_the_parser
    assert_predicate @legacy.base_uri, :absolute?
    assert_predicate @modern.base_uri, :absolute?
    assert_same(URI::RFC2396_PARSER, @legacy.base_uri.parser)
    assert_same(URI::RFC3986_PARSER, @modern.base_uri.parser)
  end

  def test_relative_base_is_rejected
    assert_raise(URI::BadURIError) do
      URI::ConnectionPlan.new('relative/path', parser: URI::RFC3986_PARSER)
    end
  end

  def test_path_only_merge_keeps_registered_target
    # Normal merge that only changes the path, interleaved across parsers.
    legacy_target = @legacy.resolve('/v2/other')
    modern_target = @modern.resolve('/v2/other')

    assert_equal('http://api.service.test:8080/v2/other', legacy_target.to_s)
    assert_equal('http://api.service.test:8080/v2/other', modern_target.to_s)

    assert @connector.connect(legacy_target)
    assert @connector.connect(modern_target)

    assert_equal(
      [[API_HOST, API_PORT, true], [API_HOST, API_PORT, true]],
      @connector.attempts.map(&:to_a),
    )
  end

  def test_authority_swap_merge_targets_the_other_registered_host
    # Normal merge that replaces the authority with the other registered
    # target, interleaved across parsers.
    ref = "//#{CDN_HOST}:#{CDN_PORT}/assets/a.js"

    modern_target = @modern.resolve(ref)
    legacy_target = @legacy.resolve(ref)

    [modern_target, legacy_target].each do |target|
      assert_equal(CDN_HOST, target.host)
      assert_equal(CDN_PORT, target.port)
      assert_equal("http://#{CDN_HOST}:#{CDN_PORT}/assets/a.js", target.to_s)
      assert @connector.connect(target)
    end

    assert_equal(
      [[CDN_HOST, CDN_PORT, true], [CDN_HOST, CDN_PORT, true]],
      @connector.attempts.map(&:to_a),
    )
  end

  def test_merged_copies_carry_the_retained_parser
    path_target = @legacy.resolve('/v2/other')
    auth_target = @modern.resolve("//#{CDN_HOST}:#{CDN_PORT}/x")

    assert_same(URI::RFC2396_PARSER, path_target.parser)
    assert_same(URI::RFC3986_PARSER, auth_target.parser)

    # A further copy/merge still honours the original plan's contract.
    again = path_target.merge('/deeper/leaf')
    assert_same(URI::RFC2396_PARSER, again.parser)
    assert_equal('http://api.service.test:8080/deeper/leaf', again.to_s)
  end

  def test_unregistered_target_is_denied_but_still_recorded
    target = @modern.resolve('//evil.example.test:9090/assets/a.js')
    refute @connector.connect(target)

    assert_equal(
      [['evil.example.test', 9090, false]],
      @connector.attempts.map(&:to_a),
    )
  end

  def test_registered_host_on_wrong_port_is_denied
    target = @modern.resolve("//#{CDN_HOST}:1234/assets/a.js")
    refute @connector.connect(target)
    assert_equal([[CDN_HOST, 1234, false]], @connector.attempts.map(&:to_a))
  end

  def test_scheme_default_port_is_normalized_for_admission
    connector = URI::InMemoryConnector.new(API_HOST => 80)
    # No explicit port: HTTP supplies the default port 80, so it must match.
    target = @modern.resolve("//#{API_HOST}/no-port")
    assert_equal(80, target.port)
    assert connector.connect(target)
    assert_equal([[API_HOST, 80, true]], connector.attempts.map(&:to_a))
  end

  def test_retained_contract_survives_process_default_switch
    # Interleave parser usage while another caller flips the process default.
    first = @modern.resolve('/v2/other')

    original = URI::PARSER
    URI.parser = URI::RFC2396_PARSER
    begin
      second = @modern.resolve('/v3/other')
      third = @legacy.resolve('/v4/other')
    ensure
      URI.parser = original
    end

    assert_same(URI::RFC3986_PARSER, first.parser)
    assert_same(URI::RFC3986_PARSER, second.parser)
    assert_same(URI::RFC2396_PARSER, third.parser)

    # The established plans still admit exactly the targets they resolved.
    assert @connector.connect(first)
    assert @connector.connect(second)
    assert @connector.connect(third)
    assert(@connector.attempts.all?(&:approved?))
  end

  def test_retained_contract_survives_default_constant_replacement
    # Strongest drift check: even replacing the DEFAULT_PARSER constant itself
    # must not change an established plan's parsing rules or admission.
    original_default = URI::DEFAULT_PARSER
    URI.send(:remove_const, :DEFAULT_PARSER)
    URI.const_set(:DEFAULT_PARSER, URI::RFC2396_PARSER)
    begin
      modern_target = @modern.resolve("/v2/other")
      legacy_target = @legacy.resolve("/v2/other")

      assert_same(URI::RFC3986_PARSER, modern_target.parser)
      assert_same(URI::RFC2396_PARSER, legacy_target.parser)
      assert @connector.connect(modern_target)
      assert @connector.connect(legacy_target)
    ensure
      URI.send(:remove_const, :DEFAULT_PARSER)
      URI.const_set(:DEFAULT_PARSER, original_default)
    end
  end

  def test_distinct_parsers_keep_their_divergent_rules
    # A space in the query is accepted by RFC 3986 but rejected by RFC 2396.
    modern_target = @modern.resolve('search?q=a b')
    assert_equal('q=a%20b', modern_target.query)
    assert_same(URI::RFC3986_PARSER, modern_target.parser)

    assert_raise(URI::InvalidURIError) do
      @legacy.resolve('search?q=a b')
    end
  end

  def test_interleaved_resolution_records_exact_host_port_and_approval
    # Deliberately alternate the two parsers and the two kinds of merge.
    results = []
    results << @legacy.resolve('/v2/other')                              # path, legacy
    results << @modern.resolve("//#{CDN_HOST}:#{CDN_PORT}/a.js")        # authority, modern
    results << @modern.resolve('/v2/other')                              # path, modern
    results << @legacy.resolve("//#{CDN_HOST}:#{CDN_PORT}/b.js")        # authority, legacy

    approvals = results.map { |uri| @connector.connect(uri) }

    assert_equal(
      [
        [API_HOST, API_PORT, true],
        [CDN_HOST, CDN_PORT, true],
        [API_HOST, API_PORT, true],
        [CDN_HOST, CDN_PORT, true],
      ],
      @connector.attempts.map(&:to_a),
    )
    assert_equal([true, true, true, true], approvals)
    assert_equal(
      [URI::RFC2396_PARSER, URI::RFC3986_PARSER,
       URI::RFC3986_PARSER, URI::RFC2396_PARSER],
      results.map(&:parser),
    )
  end

  def test_connector_accepts_enumerable_targets
    connector = URI::InMemoryConnector.new([[API_HOST, API_PORT]])
    target = @modern.resolve('/v2/other')
    assert connector.connect(target)
    assert_equal([[API_HOST, API_PORT]], connector.targets)
  end
end
