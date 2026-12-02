# frozen_string_literal: true

require 'minitest/autorun'
require 'rack/mock'
require 'rack/lint'
require 'rack/request'
require 'rack/urlmap'
require 'rack/contrib/access'
require 'rack/contrib/route_exceptions'

describe "Rack::Access together with Rack::RouteExceptions" do

  class FirstLevelError < StandardError; end
  class OtherLevelError < StandardError; end
  class HandlerRaisedError < StandardError; end

  before do
    @calls = []

    @main_app = lambda do |env|
      @calls << [:main, env['PATH_INFO'].dup]
      raise Object.const_get(env['raise_error'])
    end

    @first_handler = lambda do |env|
      @calls << [:first_handler, env['PATH_INFO'].dup]
      [200, { 'content-type' => 'text/plain' }, ['first handler body']]
    end

    @other_handler = lambda do |env|
      @calls << [:other_handler, env['PATH_INFO'].dup]
      [200, { 'content-type' => 'text/plain' }, ['other handler body']]
    end

    @shared_handler = lambda do |env|
      @calls << [:shared_handler, env['PATH_INFO'].dup]
      [200, { 'content-type' => 'text/plain' }, ['shared handler body']]
    end

    @raising_handler = lambda do |env|
      @calls << [:raising_handler, env['PATH_INFO'].dup]
      raise HandlerRaisedError, 'the error handler failed on its own'
    end

    Rack::RouteExceptions::ROUTES.clear
    Rack::RouteExceptions.route(FirstLevelError,  '/errors/first')
    Rack::RouteExceptions.route(OtherLevelError,  '/errors/other')
    Rack::RouteExceptions.route(HandlerRaisedError, '/errors/raising')
  end

  # One Rack::Access layer guards the original request path (the main app),
  # a separate layer guards the path Rack::RouteExceptions rewrites the env
  # to (the error handlers). Each layer carries its own resource mapping.
  def build_stack(handler_access_mapping)
    handlers = Rack::URLMap.new(
      '/errors/first'   => @first_handler,
      '/errors/other'   => @other_handler,
      '/errors/raising' => @raising_handler
    )

    handler_router = Rack::Access.new(handlers, handler_access_mapping)

    main_app = Rack::Access.new(@main_app, '/boom' => ['10.0.0.1'])

    app = lambda do |env|
      if env['PATH_INFO'].start_with?('/errors/')
        handler_router.call(env)
      else
        main_app.call(env)
      end
    end

    Rack::Lint.new(Rack::RouteExceptions.new(app))
  end

  def request!(error, remote_addr)
    env = Rack::MockRequest.env_for(
      '/boom',
      'REMOTE_ADDR' => remote_addr,
      'raise_error' => error.name
    )
    response = begin
      status, headers, body = @stack.call(env)
      Rack::MockResponse.new(status, headers, body)
    rescue Exception => raised
      raised
    end
    [env, response]
  end

  specify "original request is allowed while a separately mapped error handler is denied" do
    @stack = build_stack('/errors' => ['127.0.0.1'])

    env, response = request!(FirstLevelError, '10.0.0.1')

    _(response.status).must_equal 403
    _(response.body).must_equal ''

    audit = env[Rack::Access::AUTHORIZATION_AUDIT]
    _(audit.length).must_equal 2
    _(audit[0]).must_equal(
      :path => '/boom', :remote_ip => '10.0.0.1',
      :mapped => true, :authorized => true
    )
    _(audit[1]).must_equal(
      :path => '/errors/first', :remote_ip => '10.0.0.1',
      :mapped => true, :authorized => false
    )

    _(@calls).must_equal [[:main, '/boom']]
  end

  specify "both layers allow and the independent handler renders the response" do
    @stack = build_stack('/errors' => ['10.0.0.1', '127.0.0.1'])

    env, response = request!(OtherLevelError, '10.0.0.1')

    _(response.status).must_equal 200
    _(response.body).must_equal 'other handler body'

    audit = env[Rack::Access::AUTHORIZATION_AUDIT]
    _(audit.map { |entry| entry[:authorized] }).must_equal [true, true]
    _(audit.map { |entry| entry[:path] }).must_equal ['/boom', '/errors/other']

    _(@calls).must_equal [[:main, '/boom'], [:other_handler, '']]
  end

  specify "two exceptions on the same request path select two independent handlers" do
    @stack = build_stack('/errors' => ['10.0.0.1'])

    env_a, response_a = request!(FirstLevelError, '10.0.0.1')
    _(response_a.status).must_equal 200
    _(response_a.body).must_equal 'first handler body'

    env_b, response_b = request!(OtherLevelError, '10.0.0.1')
    _(response_b.status).must_equal 200
    _(response_b.body).must_equal 'other handler body'

    _(env_a[Rack::Access::AUTHORIZATION_AUDIT].map { |e| e[:path] })
      .must_equal ['/boom', '/errors/first']
    _(env_b[Rack::Access::AUTHORIZATION_AUDIT].map { |e| e[:path] })
      .must_equal ['/boom', '/errors/other']

    _(@calls).must_equal [
      [:main, '/boom'], [:first_handler, ''],
      [:main, '/boom'], [:other_handler, '']
    ]
  end

  specify "a second mapping reuses the same handler through another exception" do
    handlers = Rack::URLMap.new('/errors/first' => @shared_handler,
                                '/errors/other' => @shared_handler)
    handler_router = Rack::Access.new(handlers, '/errors' => ['10.0.0.1'])
    main_app = Rack::Access.new(@main_app, '/boom' => ['10.0.0.1'])
    app = lambda do |env|
      if env['PATH_INFO'].start_with?('/errors/')
        handler_router.call(env)
      else
        main_app.call(env)
      end
    end
    @stack = Rack::Lint.new(Rack::RouteExceptions.new(app))

    env_a, response_a = request!(FirstLevelError, '10.0.0.1')
    env_b, response_b = request!(OtherLevelError, '10.0.0.1')

    _(response_a.body).must_equal 'shared handler body'
    _(response_b.body).must_equal 'shared handler body'
    _(@calls).must_equal [
      [:main, '/boom'], [:shared_handler, ''],
      [:main, '/boom'], [:shared_handler, '']
    ]
    _(env_a[Rack::Access::AUTHORIZATION_AUDIT].last[:path])
      .must_equal '/errors/first'
    _(env_b[Rack::Access::AUTHORIZATION_AUDIT].last[:path])
      .must_equal '/errors/other'
  end

  specify "a handler raising after both layers allow propagates the handler error" do
    @stack = build_stack('/errors' => ['10.0.0.1'])

    env, raised = request!(HandlerRaisedError, '10.0.0.1')

    _(raised).must_be_instance_of HandlerRaisedError
    _(raised.message).must_equal 'the error handler failed on its own'

    audit = env[Rack::Access::AUTHORIZATION_AUDIT]
    _(audit.map { |entry| entry[:authorized] }).must_equal [true, true]
    _(audit.map { |entry| entry[:path] }).must_equal ['/boom', '/errors/raising']

    _(@calls).must_equal [[:main, '/boom'], [:raising_handler, '']]
  end

  specify "records a denied original request without entering the main app" do
    @stack = build_stack('/errors' => ['10.0.0.1'])

    env, response = request!(FirstLevelError, '203.0.113.7')

    _(response.status).must_equal 403
    _(env[Rack::Access::AUTHORIZATION_AUDIT]).must_equal [
      {
        :path => '/boom', :remote_ip => '203.0.113.7',
        :mapped => true, :authorized => false
      }
    ]
    _(@calls).must_equal []
  end
end
