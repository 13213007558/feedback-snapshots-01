# frozen_string_literal: true

require 'rack'
require 'rack/contrib/header_propagation'

module Rack
  # Rack::RepresentationCache is the cache layer of a Rack gateway that keeps
  # a business representation's final headers together with its body.
  #
  # Unlike Rack::ResponseCache (which is write-only and stores the body value
  # under a path key), this middleware is a read-through cache:
  #
  #   * Plain GET/HEAD requests without conditional headers are served from a
  #     stored Rack::HeaderPropagation::Snapshot when one exists, so the
  #     application and every inner middleware (including the response header
  #     configuration and the conditional check) may not run at all.
  #   * A miss calls the inner stack. A successful 200 is stored as a snapshot
  #     of the final headers the cache observes plus the body chunks.
  #   * Conditional requests (If-None-Match / If-Modified-Since) always reach
  #     the inner stack. When that stack terminates with a 304 -- including the
  #     early short-circuit produced by Rack::LazyConditionalGet -- the cache
  #     projects the policy-declared headers of the stored copy onto the 304.
  #     The revalidated 304 therefore carries exactly the representation
  #     version, validators and original duplicate headers of the cached copy.
  #
  # The cache object only needs +[]+ and +[]=+ (a Hash is enough). Snapshots
  # are stored under the key returned by the optional key block, which receives
  # the environment and defaults to PATH_INFO (plus QUERY_STRING when present).
  #
  #   policy = Rack::HeaderPropagation::Policy.new(
  #     %w[etag last-modified cache-control vary x-biz-version x-rep-dup]
  #   )
  #   use Rack::RepresentationCache, {}, policy: policy
  #   use Rack::ResponseHeaders do |headers|
  #     headers['x-biz-version'] = current_business_version
  #   end
  #   use Rack::LazyConditionalGet
  #   run BusinessApp
  #
  # Routes that do not use this middleware are unaffected.
  class RepresentationCache
    CONDITIONAL_ENV_KEYS = %w[HTTP_IF_NONE_MATCH HTTP_IF_MODIFIED_SINCE].freeze
    READ_METHODS = %w[GET HEAD].freeze

    # Number of requests served from a stored snapshot.
    attr_reader :hits

    # Number of plain read requests that reached the inner stack.
    attr_reader :misses

    # Number of 304 responses reconciled against a stored snapshot.
    attr_reader :reconciliations

    # @param app [#call] the inner Rack application or middleware.
    # @param cache [Object] Hash-like store supporting +[]+ and +[]=+.
    # @param policy [Rack::HeaderPropagation::Policy] the declaration of which
    #   final headers propagate with the representation.
    # @param key_proc [#call] optional callable receiving +env+ and returning
    #   the cache key. When omitted the block passed to #new is used.
    def initialize(app, cache = {}, policy: HeaderPropagation::Policy.new, key_proc: nil, &block)
      @app = app
      @cache = cache
      @policy = policy || HeaderPropagation::Policy.new
      @key_proc = key_proc || block || DEFAULT_KEY_PROC
      @hits = 0
      @misses = 0
      @reconciliations = 0
    end

    def call(env)
      return @app.call(env) unless read_method?(env)

      key = @key_proc.call(env)

      unless conditional_request?(env)
        if snapshot = read_snapshot(key)
          @hits += 1
          return snapshot.response_tuple
        end

        @misses += 1
      end

      status, headers, body = @app.call(env)

      if status == 200
        write_snapshot(key, HeaderPropagation::Snapshot.new(key, status, headers, body))
      elsif status == 304
        headers = reconcile_not_modified(key, headers)
      end

      [status, headers, body]
    end

    # Remove one representation copy, for example after a business update.
    def invalidate(key)
      @cache.delete(key) if @cache.respond_to?(:delete)
    end

    # Remove every stored snapshot.
    def clear
      if @cache.respond_to?(:clear)
        @cache.clear
      elsif @cache.respond_to?(:each_key) && @cache.respond_to?(:delete)
        @cache.each_key.to_a.each { |key| @cache.delete(key) }
      end
    end

    private

    DEFAULT_KEY_PROC = lambda do |env|
      path = env['PATH_INFO'].to_s
      query = env['QUERY_STRING'].to_s

      query.empty? ? path : "#{path}?#{query}"
    end

    def read_method?(env)
      READ_METHODS.include?(env['REQUEST_METHOD'])
    end

    def conditional_request?(env)
      CONDITIONAL_ENV_KEYS.any? { |key| env.key?(key) && !env[key].to_s.empty? }
    end

    def read_snapshot(key)
      snapshot = @cache[key]
      snapshot.is_a?(HeaderPropagation::Snapshot) ? snapshot : nil
    end

    def write_snapshot(key, snapshot)
      @cache[key] = snapshot
    end

    # Make a 304 carry the policy-declared final headers of the cached copy.
    # Responses without a matching snapshot are returned untouched so the
    # middleware stays transparent for anything it did not store.
    def reconcile_not_modified(key, headers)
      snapshot = read_snapshot(key)
      return headers unless snapshot

      @reconciliations += 1

      target = HeaderPropagation.headers_class.new.merge(headers)
      HeaderPropagation::ENTITY_HEADER_NAMES.each { |name| target.delete(name) }
      @policy.project!(target, snapshot.headers)
    end
  end
end
