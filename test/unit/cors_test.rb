# frozen_string_literal: true

require 'rack/builder'
require 'rack/lint'
require 'minitest/autorun'
require 'rack/test'
require 'mocha/minitest'
require 'rack/cors'
require 'ostruct'

Rack::Test::Session.class_eval do
  unless defined? :options
    def options(uri, params = {}, env = {}, &block)
      env = env_for(uri, env.merge(method: 'OPTIONS', params: params))
      process_request(uri, env, &block)
    end
  end
end

Rack::Test::Methods.class_eval do
  def_delegator :current_session, :options
end

module Minitest::Assertions
  def assert_cors_success(response)
    assert !response.headers['Access-Control-Allow-Origin'].nil?, 'Expected a successful CORS response'
  end

  def assert_not_cors_success(response)
    assert response.headers['Access-Control-Allow-Origin'].nil?, 'Expected a failed CORS response'
  end
end

class CaptureResult
  def initialize(app, options = {})
    @app = app
    @result_holder = options[:holder]
  end

  def call(env)
    response = @app.call(env)
    @result_holder.cors_result = env[Rack::Cors::RACK_CORS]
    response
  end
end

class FakeProxy
  def initialize(app, _options = {})
    @app = app
  end

  def call(env)
    status, headers, body = @app.call(env)
    headers['vary'] = %w[Origin User-Agent]
    [status, headers, body]
  end
end

# Minimal shared-cache stand-in. It only caches GET responses and keys each
# stored response on the request headers named in its Vary header, which is how
# a shared cache decides whether a stored response can be reused.
class SharedCache
  Entry = Struct.new(:vary_values, :status, :headers, :body)

  CACHEABLE_METHODS = %w[GET HEAD OPTIONS].freeze

  attr_reader :hits, :misses

  def initialize(app)
    @app = app
    @entries = Hash.new { |hash, key| hash[key] = [] }
    @hits = 0
    @misses = 0
  end

  def call(env)
    key = [env['REQUEST_METHOD'], env['PATH_INFO']]

    if CACHEABLE_METHODS.include?(env['REQUEST_METHOD'])
      entry = @entries[key].find { |candidate| reusable?(candidate, env) }
      if entry
        @hits += 1
        return [entry.status, entry.headers.merge('x-cache' => 'HIT'), [entry.body]]
      end
    end

    status, headers, body = @app.call(env)
    payload = +''
    body.each { |chunk| payload << chunk }
    body.close if body.respond_to?(:close)

    @entries[key] << Entry.new(vary_values(headers, env), status, headers, payload) if CACHEABLE_METHODS.include?(env['REQUEST_METHOD'])
    @misses += 1
    [status, headers.merge('x-cache' => 'MISS'), [payload]]
  end

  private

  def vary_values(headers, env)
    vary = headers.keys.find { |key| key.to_s.casecmp?('vary') }
    return {} unless vary

    headers[vary].to_s.split(/,\s*/).reject(&:empty?).to_h do |name|
      [name.downcase, request_header(env, name)]
    end
  end

  def reusable?(entry, env)
    entry.vary_values.all? do |name, value|
      name == '*' ? false : request_header(env, name) == value
    end
  end

  def request_header(env, name)
    env["HTTP_#{name.upcase.tr('-', '_')}"] || env[name]
  end
end

Rack::MockResponse.infect_an_assertion :assert_cors_success, :must_render_cors_success, :only_one_argument
Rack::MockResponse.infect_an_assertion :assert_not_cors_success, :wont_render_cors_success, :only_one_argument

# A downstream app that already negotiates on language and content encoding
# and advertises that through Vary, like a normal internal endpoint would. It
# echoes the Origin so a cached body can be traced back to the request that
# produced it, and rejects one path to model an application level failure.
class NegotiatingApp
  def call(env)
    body = "origin=#{env['HTTP_ORIGIN']} lang=#{env['HTTP_ACCEPT_LANGUAGE']} encoding=#{env['HTTP_ACCEPT_ENCODING']}"
    status = env['PATH_INFO'] == '/forbidden' ? 403 : 200
    [status, { 'content-type' => 'text/plain', 'vary' => 'Accept-Language, Accept-Encoding' }, [body]]
  end
end

describe Rack::Cors do
  include Rack::Test::Methods

  attr_accessor :cors_result

  def load_app(name, options = {})
    test = self
    Rack::Builder.new do
      use CaptureResult, holder: test
      eval File.read(File.dirname(__FILE__) + "/#{name}.ru")
      use FakeProxy if options[:proxy]
      map('/') do
        run(lambda do |_env|
          [200, { 'content-type' => 'text/html' }, ['success']]
        end)
      end
    end
  end

  let(:app) { load_app('test') }

  it 'should support simple CORS request' do
    successful_cors_request
    _(cors_result).must_be :hit
  end

  it "should not return CORS headers if Origin header isn't present" do
    get '/'
    _(last_response).wont_render_cors_success
    _(cors_result).wont_be :hit
  end

  it 'should support OPTIONS CORS request' do
    successful_cors_request '/options', method: :options
  end

  it 'should support regex origins configuration' do
    successful_cors_request origin: 'http://192.168.0.1:1234'
  end

  it 'should support subdomain example' do
    successful_cors_request origin: 'http://subdomain.example.com'
  end

  it 'should support proc origins configuration' do
    successful_cors_request '/proc-origin', origin: 'http://10.10.10.10:3000'
  end

  it 'should support lambda origin configuration' do
    successful_cors_request '/lambda-origin', origin: 'http://10.10.10.10:3000'
  end

  it 'should support proc origins configuration (inverse)' do
    cors_request '/proc-origin', origin: 'http://bad.guy'
    _(last_response).wont_render_cors_success
  end

  it 'should not mix up path rules across origins' do
    header 'Origin', 'http://10.10.10.10:3000'
    get '/' # / is configured in a separate rule block
    _(last_response).wont_render_cors_success
  end

  it 'should support alternative X-Origin header' do
    header 'X-Origin', 'http://localhost:3000'
    get '/'
    _(last_response).must_render_cors_success
  end

  it 'should support expose header configuration' do
    successful_cors_request '/expose_single_header'
    _(last_response.headers['Access-Control-Expose-Headers']).must_equal 'expose-test'
  end

  it 'should support expose multiple header configuration' do
    successful_cors_request '/expose_multiple_headers'
    _(last_response.headers['Access-Control-Expose-Headers']).must_equal 'expose-test-1, expose-test-2'
  end

  # Explanation: http://www.fastly.com/blog/best-practices-for-using-the-vary-header/
  it "should add Vary header if resource matches even if Origin header isn't present" do
    get '/'
    _(last_response).wont_render_cors_success
    _(last_response.headers['Vary']).must_equal 'Origin'
  end

  it 'should add Vary header based on :vary option' do
    successful_cors_request '/vary_test'
    _(last_response.headers['Vary']).must_equal 'Origin, Host'
  end

  it 'decode URL and resolve paths before resource matching' do
    header 'Origin', 'http://localhost:3000'
    get '/public/a/..%2F..%2Fprivate/stuff'
    _(last_response).wont_render_cors_success
  end

  describe 'with upstream Vary headers' do
    let(:app) { load_app('test', { proxy: true }) }

    it 'should add to them' do
      successful_cors_request '/vary_test'
      _(last_response.headers['Vary']).must_equal 'Origin, User-Agent, Host'
    end
  end

  describe 'with a shared cache' do
    let(:app) do
      Rack::Builder.new do
        use SharedCache
        use Rack::Cors do
          allow do
            origins 'localhost:3000', '127.0.0.1:3000'
            resource '/resource', methods: %i[get options]
            resource '/forbidden', methods: %i[get]
          end
        end
        run NegotiatingApp.new
      end.to_app
    end

    def get_as(origin, path = '/resource', headers = {})
      header 'Origin', origin
      headers.each { |name, value| header name, value }
      get path
    end

    def preflight_as(origin, path = '/resource', request_method: 'GET', request_headers: nil)
      header 'Origin', origin
      header 'Access-Control-Request-Method', request_method
      header 'Access-Control-Request-Headers', request_headers
      options path
    end

    it 'keeps a cached response from one allowed origin away from another' do
      get_as 'http://localhost:3000'
      _(last_response.headers['x-cache']).must_equal 'MISS'
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://localhost:3000'
      _(last_response.body).must_include 'origin=http://localhost:3000'

      get_as 'http://127.0.0.1:3000'
      _(last_response.headers['x-cache']).must_equal 'MISS'
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://127.0.0.1:3000'
      _(last_response.body).must_include 'origin=http://127.0.0.1:3000'

      get_as 'http://localhost:3000'
      _(last_response.headers['x-cache']).must_equal 'HIT'
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://localhost:3000'
      _(last_response.body).must_include 'origin=http://localhost:3000'
    end

    it 'reuses the cached response for the same allowed origin' do
      get_as 'http://localhost:3000'
      first_body = last_response.body

      get_as 'http://localhost:3000'
      _(last_response.headers['x-cache']).must_equal 'HIT'
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://localhost:3000'
      _(last_response.body).must_equal first_body
    end

    it 'does not serve an allowed origin response to a rejected origin' do
      get_as 'http://localhost:3000'

      get_as 'http://allyourdataarebelongtous.com'
      _(last_response.headers['x-cache']).must_equal 'MISS'
      _(last_response.headers['Access-Control-Allow-Origin']).must_be_nil
      _(last_response.body).wont_include 'http://localhost:3000'
    end

    it 'keeps a rejected origin out of the cached allowed response' do
      get_as 'http://allyourdataarebelongtous.com'
      _(last_response.headers['x-cache']).must_equal 'MISS'
      _(last_response.headers['Access-Control-Allow-Origin']).must_be_nil

      get_as 'http://localhost:3000'
      _(last_response.headers['x-cache']).must_equal 'MISS'
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://localhost:3000'

      get_as 'http://allyourdataarebelongtous.com'
      _(last_response.headers['x-cache']).must_equal 'HIT'
      _(last_response.headers['Access-Control-Allow-Origin']).must_be_nil
    end

    it 'still reuses ordinary internal responses without an Origin' do
      get '/resource'
      first_body = last_response.body
      _(last_response.headers['x-cache']).must_equal 'MISS'
      _(last_response.headers['Access-Control-Allow-Origin']).must_be_nil

      get '/resource'
      _(last_response.headers['x-cache']).must_equal 'HIT'
      _(last_response.body).must_equal first_body
    end

    it 'sends preflight responses back to the right origin' do
      preflight_as 'http://localhost:3000'
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://localhost:3000'

      preflight_as 'http://127.0.0.1:3000'
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://127.0.0.1:3000'
    end

    it 'varies preflight responses on the requested method and headers' do
      preflight_as 'http://localhost:3000'
      _(last_response.headers['Vary']).must_include 'Origin'
      _(last_response.headers['Vary']).must_include 'Access-Control-Request-Method'
      _(last_response.headers['Vary']).must_include 'Access-Control-Request-Headers'

      preflight_as 'http://localhost:3000', request_method: 'DELETE'
      _(last_response.headers['Access-Control-Allow-Origin']).must_be_nil
      _(last_response.headers['x-cache']).must_equal 'MISS'
    end

    it 'varies preflight responses even when the origin is rejected' do
      preflight_as 'http://allyourdataarebelongtous.com'
      _(last_response.headers['Access-Control-Allow-Origin']).must_be_nil
      _(last_response.headers['Vary']).must_equal(
        'Origin, Access-Control-Request-Method, Access-Control-Request-Headers'
      )
    end

    it 'does not serve a rejected preflight to an allowed origin' do
      preflight_as 'http://allyourdataarebelongtous.com'
      _(last_response.headers['Access-Control-Allow-Origin']).must_be_nil

      preflight_as 'http://localhost:3000'
      _(last_response.headers['x-cache']).must_equal 'MISS'
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://localhost:3000'

      preflight_as 'http://allyourdataarebelongtous.com'
      _(last_response.headers['x-cache']).must_equal 'HIT'
      _(last_response.headers['Access-Control-Allow-Origin']).must_be_nil
    end

    it 'leaves responses for paths without CORS rules alone' do
      get '/internal'
      _(last_response.headers['Vary']).must_equal 'Accept-Language, Accept-Encoding'
      _(last_response.headers['Access-Control-Allow-Origin']).must_be_nil
    end

    it 'keeps the application language and encoding variance' do
      get_as 'http://localhost:3000', '/resource', 'Accept-Language' => 'en', 'Accept-Encoding' => 'gzip'
      vary = last_response.headers['Vary']
      _(vary).must_include 'Accept-Language'
      _(vary).must_include 'Accept-Encoding'
      _(vary).must_include 'Origin'
      english = last_response.body

      get_as 'http://localhost:3000', '/resource', 'Accept-Language' => 'fr', 'Accept-Encoding' => 'gzip'
      _(last_response.headers['x-cache']).must_equal 'MISS'
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://localhost:3000'
      _(last_response.body).wont_equal english
      _(last_response.body).must_include 'lang=fr'
    end

    it 'keeps repeated field names out of the merged Vary header' do
      get_as 'http://localhost:3000'
      fields = last_response.headers['Vary'].split(/,\s*/)
      _(fields).must_equal fields.uniq
      _(fields.count { |f| f.casecmp?('Origin') }).must_equal 1
    end

    it 'merges Vary into application rejections on CORS paths' do
      get_as 'http://localhost:3000', '/forbidden'
      _(last_response.status).must_equal 403
      _(last_response.headers['Vary']).must_include 'Origin'
      _(last_response.headers['Vary']).must_include 'Accept-Language'

      get_as 'http://127.0.0.1:3000', '/forbidden'
      _(last_response.status).must_equal 403
      _(last_response.headers['x-cache']).must_equal 'MISS'
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://127.0.0.1:3000'
      _(last_response.body).must_include 'origin=http://127.0.0.1:3000'
    end
  end

  it 'should add Vary header if Access-Control-Allow-Origin header was added and if it is specific' do
    successful_cors_request '/', origin: 'http://192.168.0.3:8080'
    _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://192.168.0.3:8080'
    _(last_response.headers['Vary']).wont_be_nil
  end

  it 'should add Vary header even if Access-Control-Allow-Origin header was added and it is generic (*)' do
    successful_cors_request '/public_without_credentials', origin: 'http://192.168.1.3:8080'
    _(last_response.headers['Access-Control-Allow-Origin']).must_equal '*'
    _(last_response.headers['Vary']).must_equal 'Origin'
  end

  it 'should support multi allow configurations for the same resource' do
    successful_cors_request '/multi-allow-config', origin: 'http://mucho-grande.com'
    _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://mucho-grande.com'
    _(last_response.headers['Vary']).must_equal 'Origin'

    successful_cors_request '/multi-allow-config', origin: 'http://192.168.1.3:8080'
    _(last_response.headers['Access-Control-Allow-Origin']).must_equal '*'
    _(last_response.headers['Vary']).must_equal 'Origin'
  end

  it 'should not return CORS headers on OPTIONS request if Access-Control-Allow-Origin is not present' do
    options '/get-only'
    _(last_response.headers['Access-Control-Allow-Origin']).must_be_nil
  end

  it 'should not apply CORS headers if it does not match conditional on resource' do
    header 'Origin', 'http://192.168.0.1:1234'
    get '/conditional'
    _(last_response).wont_render_cors_success
  end

  it 'should apply CORS headers if it does match conditional on resource' do
    header 'X-OK', '1'
    successful_cors_request '/conditional', origin: 'http://192.168.0.1:1234'
  end

  it 'should not allow everything if Origin is configured as blank string' do
    cors_request '/blank-origin', origin: 'http://example.net'
    _(last_response).wont_render_cors_success
  end

  it 'should not allow credentials for public resources' do
    successful_cors_request '/public'
    _(last_response.headers['Access-Control-Allow-Credentials']).must_be_nil
  end

  describe 'logging' do
    it 'should not log debug messages if debug option is false' do
      app = mock
      app.stubs(:call).returns(200, {}, [''])

      logger = mock
      logger.expects(:debug).never

      cors = Rack::Cors.new(app, debug: false, logger: logger) {}
      cors.send(:debug, {}, 'testing')
    end

    it 'should log debug messages if debug option is true' do
      app = mock
      app.stubs(:call).returns(200, {}, [''])

      logger = mock
      logger.expects(:debug)

      cors = Rack::Cors.new(app, debug: true, logger: logger) {}
      cors.send(:debug, {}, 'testing')
    end

    it 'should use rack.logger if available' do
      app = mock
      app.stubs(:call).returns([200, {}, ['']])

      logger = mock
      logger.expects(:debug).at_least_once

      cors = Rack::Cors.new(app, debug: true) {}
      cors.call({ 'rack.logger' => logger, 'HTTP_ORIGIN' => 'test.com' })
    end

    it 'should use logger proc' do
      app = mock
      app.stubs(:call).returns([200, {}, ['']])

      logger = mock
      logger.expects(:debug)

      cors = Rack::Cors.new(app, debug: true, logger: proc { logger }) {}
      cors.call({ 'HTTP_ORIGIN' => 'test.com' })
    end

    describe 'with Rails setup' do
      after do
        ::Rails.logger = nil if defined?(::Rails)
      end

      it 'should use Rails.logger if available' do
        app = mock
        app.stubs(:call).returns([200, {}, ['']])

        logger = mock
        logger.expects(:debug)

        ::Rails = OpenStruct.new(logger: logger)

        cors = Rack::Cors.new(app, debug: true) {}
        cors.call({ 'HTTP_ORIGIN' => 'test.com' })
      end
    end

    it 'should use Logger if none is set' do
      app = mock
      app.stubs(:call).returns([200, {}, ['']])

      logger = mock
      Logger.expects(:new).returns(logger)
      logger.expects(:tap).returns(logger)
      logger.expects(:debug)

      cors = Rack::Cors.new(app, debug: true) {}
      cors.call({ 'HTTP_ORIGIN' => 'test.com' })
    end
  end

  describe 'preflight requests' do
    it 'should fail if origin is invalid' do
      preflight_request('http://allyourdataarebelongtous.com', '/')
      _(last_response).wont_render_cors_success
      _(cors_result).wont_be :hit
      _(cors_result).must_be :preflight
    end

    it 'should fail if Access-Control-Request-Method is not allowed' do
      preflight_request('http://localhost:3000', '/get-only', method: :post)
      _(last_response).wont_render_cors_success
      _(cors_result.miss_reason).must_equal Rack::Cors::Result::MISS_DENY_METHOD
      _(cors_result).wont_be :hit
      _(cors_result).must_be :preflight
    end

    it 'should fail if header is not allowed' do
      preflight_request('http://localhost:3000', '/single_header', headers: 'Fooey')
      _(last_response).wont_render_cors_success
      _(cors_result.miss_reason).must_equal Rack::Cors::Result::MISS_DENY_HEADER
      _(cors_result).wont_be :hit
      _(cors_result).must_be :preflight
    end

    it 'should allow any header if headers = :any' do
      preflight_request('http://localhost:3000', '/', headers: 'Fooey')
      _(last_response).must_render_cors_success
    end

    it 'should allow any method if methods = :any' do
      preflight_request('http://localhost:3000', '/', methods: :any)
      _(last_response).must_render_cors_success
    end

    it 'allows PATCH method' do
      preflight_request('http://localhost:3000', '/', methods: [:patch])
      _(last_response).must_render_cors_success
    end

    it 'should allow header case insensitive match' do
      preflight_request('http://localhost:3000', '/single_header', headers: 'X-Domain-Token')
      _(last_response).must_render_cors_success
    end

    it 'should allow multiple headers match' do
      # Webkit style
      preflight_request('http://localhost:3000', '/two_headers', headers: 'X-Requested-With, X-Domain-Token')
      _(last_response).must_render_cors_success

      # Gecko style
      preflight_request('http://localhost:3000', '/two_headers', headers: 'x-requested-with,x-domain-token')
      _(last_response).must_render_cors_success
    end

    it "should allow '*' origins to allow any origin" do
      preflight_request('http://locohost:3000', '/public')
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal '*'
    end

    it "should allow resource paths containing '$' char" do
      preflight_request('http://localhost:3000', '/$batch', method: :post)
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).wont_equal nil
      _(last_response.headers['Access-Control-Allow-Methods']).must_equal 'POST'
    end

    it "should allow '/<path>/' resource if match pattern is /<path>/*" do
      preflight_request('http://localhost:3000', '/wildcard/')
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).wont_equal nil
    end

    it "should allow '/<path>' resource if match pattern is /<path>/*" do
      preflight_request('http://localhost:3000', '/wildcard')
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).wont_equal nil
    end

    it "should allow '*' origin to allow any origin, and set '*' if no credentials required" do
      preflight_request('http://locohost:3000', '/public_without_credentials')
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal '*'
    end

    it 'should return "file://" as header with "file://" as origin' do
      preflight_request('file://', '/')
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'file://'
    end

    it 'supports custom protocols in origin' do
      preflight_request('custom-protocol://abcdefg', '/')
      _(last_response).must_render_cors_success
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'custom-protocol://abcdefg'
    end

    describe '' do
      let(:app) do
        test = self
        Rack::Builder.new do
          use CaptureResult, holder: test
          use Rack::Cors, debug: true, logger: Logger.new(StringIO.new) do
            allow do
              origins '*'
              resource '/', methods: :post
            end
          end
          map('/') do
            run ->(_env) { [500, {}, ['FAIL!']] }
          end
        end
      end

      it 'should not send failed preflight requests thru the app' do
        preflight_request('http://localhost', '/', method: :unsupported)
        _(last_response).wont_render_cors_success
        _(last_response.status).must_equal 200
        _(cors_result).must_be :preflight
        _(cors_result).wont_be :hit
        _(cors_result.miss_reason).must_equal Rack::Cors::Result::MISS_DENY_METHOD
      end
    end
  end

  describe 'with insecure configuration' do
    let(:app) { load_app('insecure') }

    it 'should raise an error' do
      _(proc { cors_request '/public' }).must_raise Rack::Cors::Resource::CorsMisconfigurationError
    end
  end

  describe 'with non HTTP config' do
    let(:app) { load_app('non_http') }

    it 'should support non http/https origins' do
      successful_cors_request '/public', origin: 'content://com.company.app'
    end
  end

  describe 'Rack::Lint' do
    def app
      @app ||= Rack::Builder.new do
        use Rack::Cors
        use Rack::Lint
        run ->(_env) { [200, { 'content-type' => 'text/html' }, ['hello']] }
      end
    end

    it 'is lint-compliant with non-CORS request' do
      get '/'
      _(last_response.status).must_equal 200
    end
  end

  describe 'with app overriding CORS header' do
    let(:app) do
      Rack::Builder.new do
        use Rack::Cors, debug: true, logger: Logger.new(StringIO.new) do
          allow do
            origins '*'
            resource '/'
          end
        end
        map('/') do
          run ->(_env) { [200, { 'Access-Control-Allow-Origin' => 'http://foo.net' }, ['success']] }
        end
      end
    end

    it 'should return app header' do
      successful_cors_request origin: 'http://example.net'
      _(last_response.headers['Access-Control-Allow-Origin']).must_equal 'http://foo.net'
    end

    it 'should return original headers if in debug' do
      successful_cors_request origin: 'http://example.net'
      _(last_response.headers['X-Rack-CORS-Original-Access-Control-Allow-Origin']).must_equal '*'
    end
  end

  describe 'with headers set to nil' do
    let(:app) do
      Rack::Builder.new do
        use Rack::Cors do
          allow do
            origins '*'
            resource '/', headers: nil
          end
        end
        map('/') do
          run ->(_env) { [200, { 'content-type' => 'text/html' }, ['hello']] }
        end
      end
    end

    it 'should succeed with CORS simple headers' do
      preflight_request('http://localhost:3000', '/', headers: 'Accept')
      _(last_response).must_render_cors_success
    end
  end

  describe 'with custom allowed headers' do
    let(:app) do
      Rack::Builder.new do
        use Rack::Cors do
          allow do
            origins '*'
            resource '/', headers: []
          end
        end
        map('/') do
          run ->(_env) { [200, { 'content-type' => 'text/html' }, ['hello']] }
        end
      end
    end

    it 'should succeed with CORS simple headers' do
      preflight_request('http://localhost:3000', '/', headers: 'Accept')
      _(last_response).must_render_cors_success
      preflight_request('http://localhost:3000', '/', headers: 'Accept-Language')
      _(last_response).must_render_cors_success
      preflight_request('http://localhost:3000', '/', headers: 'Content-Type')
      _(last_response).must_render_cors_success
      preflight_request('http://localhost:3000', '/', headers: 'Content-Language')
      _(last_response).must_render_cors_success
    end
  end

  protected

  def cors_request(*args)
    path = args.first.is_a?(String) ? args.first : '/'

    opts = { method: :get, origin: 'http://localhost:3000' }
    opts.merge! args.last if args.last.is_a?(Hash)

    header 'origin', opts[:origin]
    current_session.__send__ opts[:method], path, {}, test: self
  end

  def successful_cors_request(*args)
    cors_request(*args)
    _(last_response).must_render_cors_success
  end

  def preflight_request(origin, path, opts = {})
    header 'Origin', origin
    unless opts.key?(:method) && opts[:method].nil?
      header 'Access-Control-Request-Method', opts[:method] ? opts[:method].to_s.upcase : 'GET'
    end
    header 'Access-Control-Request-Headers', opts[:headers] if opts[:headers]
    options path
  end
end
