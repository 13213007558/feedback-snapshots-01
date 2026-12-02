# frozen_string_literal: true

require 'minitest/autorun'
require 'rack'
require 'rack/mock'
require 'rack/contrib'
require 'rack/contrib/header_propagation'
require 'rack/contrib/representation_cache'
require 'rack/contrib/response_headers'
require 'rack/contrib/lazy_conditional_get'

describe Rack::HeaderPropagation::Policy do
  let(:policy) do
    Rack::HeaderPropagation::Policy.new(%w[ETag X-Rep-Dup X-Biz-Version])
  end

  specify "exposes the autoloaded constants through rack/contrib" do
    _(Rack::HeaderPropagation).must_equal Rack::HeaderPropagation
    _(Rack::RepresentationCache).must_equal Rack::RepresentationCache
  end

  specify "matches header names case-insensitively and canonicalizes them" do
    _(policy.names).must_equal %w[etag x-rep-dup x-biz-version]
    _(policy.propagates?('ETAG')).must_equal true
    _(policy.propagates?('X-Rep-Dup')).must_equal true
    _(policy.include?('x-biz-version')).must_equal true
    _(policy.propagates?('content-type')).must_equal false
  end

  specify "accepts a comma separated header list" do
    comma_policy = Rack::HeaderPropagation::Policy.new('etag, X-One ,x-two')
    _(comma_policy.names).must_equal %w[etag x-one x-two]
  end

  specify "extracts declared headers and preserves duplicate values as arrays" do
    headers = Rack::Headers.new.merge(
      'ETag' => '"v1"',
      'X-Rep-Dup' => %w[a b],
      'Content-Type' => 'text/plain'
    )

    extracted = policy.extract(headers)

    _(extracted['etag']).must_equal '"v1"'
    _(extracted['x-rep-dup']).must_equal %w[a b]
    _(extracted['x-biz-version']).must_be_nil
    _(extracted['content-type']).must_be_nil

    # The stored array is a copy; mutating the extraction cannot corrupt the
    # source headers.
    extracted['x-rep-dup'] << 'c'
    _(headers['x-rep-dup']).must_equal %w[a b]
  end

  specify "project! replaces declared values wholesale and keeps duplicates" do
    target = Rack::Headers['last-modified' => 'old-date', 'x-biz-version' => 'v0']
    source = Rack::Headers[
      'etag' => '"v2"',
      'x-biz-version' => 'v2',
      'x-rep-dup' => %w[c d]
    ]

    projected = policy.project!(target, source)

    _(projected['x-biz-version']).must_equal 'v2'
    _(projected['etag']).must_equal '"v2"'
    _(projected['x-rep-dup']).must_equal %w[c d]
    _(projected['last-modified']).must_equal 'old-date'
    _(target['x-biz-version']).must_equal 'v0'
  end

  specify "for_not_modified removes entity framing headers" do
    restricted = Rack::HeaderPropagation::Policy.new(
      %w[etag content-type content-length]
    )

    result = restricted.for_not_modified(
      'etag' => '"x"',
      'content-type' => 'text/html',
      'content-length' => '3'
    )

    _(result['etag']).must_equal '"x"'
    _(result['content-type']).must_be_nil
    _(result['content-length']).must_be_nil
  end

  specify "compares the declared view of two header hashes" do
    left = Rack::Headers['x-biz-version' => 'v1', 'x-rep-dup' => %w[a b]]
    right = Rack::Headers['X-Biz-Version' => 'v1', 'X-Rep-Dup' => %w[a b], 'X-Other' => 'z']

    _(policy.same_propagated_headers?(left, right)).must_equal true
    _(policy.same_propagated_headers?(left, Rack::Headers['x-biz-version' => 'v2'])).must_equal false
  end
end

describe Rack::HeaderPropagation::Snapshot do
  specify "replays an independent response tuple and materializes the body" do
    headers = { 'x-rep-dup' => %w[a b] }
    snapshot = Rack::HeaderPropagation::Snapshot.new('/k', 200, headers, ['chunk-1', 'chunk-2'])

    status, returned_headers, body = snapshot.response_tuple
    _(status).must_equal 200
    _(body).must_equal %w[chunk-1 chunk-2]

    returned_headers['x-rep-dup'] << 'c'
    _(snapshot.headers['x-rep-dup']).must_equal %w[a b]

    second = snapshot.response_tuple
    _(second[1]['x-rep-dup']).must_equal %w[a b]
    _(second[2]).must_equal %w[chunk-1 chunk-2]
  end
end

describe Rack::RepresentationCache do
  let(:policy) do
    Rack::HeaderPropagation::Policy.new(
      %w[etag last-modified x-biz-version x-rep-dup]
    )
  end
  let(:store) { {} }

  def mock_for(app)
    Rack::MockRequest.new(app)
  end

  specify "stores the final 200 snapshot and serves hits without calling the app" do
    calls = 0
    app = lambda do |_env|
      calls += 1
      [200,
       { 'content-type' => 'text/plain',
         'etag' => '"rep-v1"',
         'x-biz-version' => 'v1',
         'x-rep-dup' => %w[dup-one dup-two] },
       ['representation-body']]
    end
    cache = Rack::RepresentationCache.new(app, store, policy: policy)

    first = mock_for(cache).get('/representations/42', lint: true)
    _(first.status).must_equal 200
    _(calls).must_equal 1
    _(store.keys).must_equal ['/representations/42']
    _(store['/representations/42']).must_be_kind_of Rack::HeaderPropagation::Snapshot

    second = mock_for(cache).get('/representations/42', lint: true)
    _(second.status).must_equal 200
    _(calls).must_equal 1
    _(cache.hits).must_equal 1
    _(cache.misses).must_equal 1
    _(second.body).must_equal 'representation-body'
    _(second.headers['x-biz-version']).must_equal 'v1'
    _(second.headers['x-rep-dup']).must_equal %w[dup-one dup-two]
    _(policy.same_propagated_headers?(second.headers, store['/representations/42'].headers)).must_equal true
  end

  specify "reconciles a bare 304 with the policy headers of the cached copy" do
    app = lambda do |env|
      if env.key?('HTTP_IF_MODIFIED_SINCE')
        [304, { 'last-modified' => env['HTTP_IF_MODIFIED_SINCE'] }, []]
      else
        [200,
         { 'content-type' => 'text/plain',
           'etag' => '"rep-v1"',
           'last-modified' => 'Wed, 02 Dec 2026 10:00:00 GMT',
           'x-biz-version' => 'v1',
           'x-rep-dup' => %w[dup-one dup-two] },
         ['body']]
      end
    end
    cache = Rack::RepresentationCache.new(app, store, policy: policy)
    request = mock_for(cache)

    request.get('/representations/42', lint: true)
    revalidated = request.get(
      '/representations/42', lint: true,
      'HTTP_IF_MODIFIED_SINCE' => 'Wed, 02 Dec 2026 10:00:00 GMT'
    )

    _(revalidated.status).must_equal 304
    _(cache.reconciliations).must_equal 1
    _(revalidated.headers['etag']).must_equal '"rep-v1"'
    _(revalidated.headers['last-modified']).must_equal 'Wed, 02 Dec 2026 10:00:00 GMT'
    _(revalidated.headers['x-biz-version']).must_equal 'v1'
    _(revalidated.headers['x-rep-dup']).must_equal %w[dup-one dup-two]
    _(revalidated.headers['content-type']).must_be_nil
    _(policy.same_propagated_headers?(revalidated.headers, store['/representations/42'].headers)).must_equal true
  end

  specify "leaves a 304 untouched when no snapshot exists for the key" do
    app = lambda do |_env|
      [304, { 'last-modified' => 'stamp' }, []]
    end
    cache = Rack::RepresentationCache.new(app, store, policy: policy)

    response = mock_for(cache).get('/missing', lint: true, 'HTTP_IF_MODIFIED_SINCE' => 'stamp')

    _(response.status).must_equal 304
    _(response.headers.to_h).must_equal({ 'last-modified' => 'stamp' })
    _(cache.reconciliations).must_equal 0
  end

  specify "passes non-GET requests through and never caches them" do
    calls = 0
    app = lambda do |_env|
      calls += 1
      [200, { 'content-type' => 'application/json' }, ['{}']]
    end
    cache = Rack::RepresentationCache.new(app, store, policy: policy)

    mock_for(cache).post('/representations/42', lint: true)
    mock_for(cache).post('/representations/42', lint: true)

    _(calls).must_equal 2
    _(store).must_be_empty
    _(cache.hits).must_equal 0
  end

  specify "supports explicit invalidation and clearing" do
    app = lambda do |_env|
      [200, { 'content-type' => 'text/plain', 'etag' => '"v1"' }, ['body']]
    end
    cache = Rack::RepresentationCache.new(app, store, policy: policy)
    request = mock_for(cache)

    request.get('/rep', lint: true)
    _(store.size).must_equal 1

    cache.invalidate('/rep')
    _(store).must_be_empty

    request.get('/rep', lint: true)
    _(store.size).must_equal 1
    cache.clear
    _(store).must_be_empty
  end

  specify "uses the key block for the cache key" do
    app = lambda { |_env| [200, { 'content-type' => 'text/plain' }, ['body']] }
    cache = Rack::RepresentationCache.new(app, store, policy: policy) do |env|
      "custom:#{env['PATH_INFO']}"
    end

    mock_for(cache).get('/rep', lint: true)

    _(store.keys).must_equal ['custom:/rep']
  end
end

describe 'Rack::RepresentationCache combined with LazyConditionalGet and ResponseHeaders' do
  FIXED_STAMP = 'Wed, 02 Dec 2026 10:00:00 GMT'
  PROPAGATION_POLICY = Rack::HeaderPropagation::Policy.new(
    %w[etag last-modified x-biz-version x-rep-dup]
  )

  def build_gateway(order)
    store = {}
    conditional_cache = {}
    header_runs = 0
    app = lambda do |_env|
      [200,
       { 'content-type' => 'text/plain',
         'etag' => '"rep-v1"',
         'x-rep-dup' => %w[dup-one dup-two],
         'rack-lazy-conditional-get' => 'yes' },
       ['representation-v1']]
    end
    header_block = lambda do |headers|
      header_runs += 1
      headers['x-biz-version'] = 'v1'
    end

    cache_layer =
      if order == :canonical
        # Cache -> LazyConditionalGet -> ResponseHeaders -> App
        header_layer = Rack::ResponseHeaders.new(app, &header_block)
        conditional_stack = Rack::LazyConditionalGet.new(header_layer, conditional_cache)
        Rack::RepresentationCache.new(conditional_stack, store, policy: PROPAGATION_POLICY) do |env|
          env['PATH_INFO']
        end
      else
        # Cache -> ResponseHeaders -> LazyConditionalGet -> App
        conditional_stack = Rack::LazyConditionalGet.new(app, conditional_cache)
        header_layer = Rack::ResponseHeaders.new(conditional_stack, &header_block)
        Rack::RepresentationCache.new(header_layer, store, policy: PROPAGATION_POLICY) do |env|
          env['PATH_INFO']
        end
      end

    conditional_cache[Rack::LazyConditionalGet::KEY] = FIXED_STAMP

    {
      mock: Rack::MockRequest.new(cache_layer),
      store: store,
      cache: cache_layer,
      header_runs: -> { header_runs }
    }
  end

  specify "canonical order: the Lazy short-circuit 304 is projected from the cached copy even though the header layer is skipped" do
    world = build_gateway(:canonical)
    request = world[:mock]

    first = request.get('/rep', lint: true)
    _(first.status).must_equal 200
    _(first.headers['last-modified']).must_equal FIXED_STAMP
    _(world[:header_runs].call).must_equal 1

    hit = request.get('/rep', lint: true)
    _(hit.status).must_equal 200
    _(world[:cache].hits).must_equal 1
    _(world[:header_runs].call).must_equal 1

    revalidated = request.get(
      '/rep', lint: true, 'HTTP_IF_MODIFIED_SINCE' => FIXED_STAMP
    )
    _(revalidated.status).must_equal 304
    _(world[:header_runs].call).must_equal 1
    _(world[:cache].reconciliations).must_equal 1
    _(revalidated.headers['x-biz-version']).must_equal 'v1'
    _(revalidated.headers['etag']).must_equal '"rep-v1"'
    _(revalidated.headers['x-rep-dup']).must_equal %w[dup-one dup-two]
    _(PROPAGATION_POLICY.same_propagated_headers?(
      revalidated.headers, world[:store]['/rep'].headers
    )).must_equal true
  end

  specify "swapped order: client headers and the cached copy stay identical to the canonical order" do
    canonical = build_gateway(:canonical)
    swapped = build_gateway(:swapped)

    canonical[:mock].get('/rep', lint: true)
    canonical_304 = canonical[:mock].get(
      '/rep', lint: true, 'HTTP_IF_MODIFIED_SINCE' => FIXED_STAMP
    )
    swapped_first = swapped[:mock].get('/rep', lint: true)
    swapped_304 = swapped[:mock].get(
      '/rep', lint: true, 'HTTP_IF_MODIFIED_SINCE' => FIXED_STAMP
    )

    _(canonical_304.status).must_equal 304
    _(swapped_first.status).must_equal 200
    _(swapped[:header_runs].call).must_equal 2
    _(swapped_304.status).must_equal 304
    _(swapped[:header_runs].call).must_equal 2

    _(PROPAGATION_POLICY.snapshot_view(swapped_304.headers)).must_equal(
      PROPAGATION_POLICY.snapshot_view(canonical_304.headers)
    )
    _(PROPAGATION_POLICY.snapshot_view(swapped[:store]['/rep'].headers)).must_equal(
      PROPAGATION_POLICY.snapshot_view(canonical[:store]['/rep'].headers)
    )
    _(swapped_304.headers['x-rep-dup']).must_equal %w[dup-one dup-two]
  end
end
