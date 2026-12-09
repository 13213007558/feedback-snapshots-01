# frozen_string_literal: true

require_relative 'helper'

separate_testing do
  require_relative '../lib/rack/lock'
  require_relative '../lib/rack/mock_request'
  require_relative '../lib/rack/lint'
end

class Lock
  attr_reader :synchronized

  def initialize
    @synchronized = false
  end

  def lock
    @synchronized = true
  end

  def unlock
    @synchronized = false
  end
end

module LockHelpers
  def lock_app(app, lock = Lock.new)
    app = if lock
      Rack::Lock.new app, lock
    else
      Rack::Lock.new app
    end
    Rack::Lint.new app
  end
end

describe Rack::Lock do
  include LockHelpers

  describe 'Body' do
    include LockHelpers

    it 'pass the body through unchanged' do
      env      = Rack::MockRequest.env_for("/")
      response = Class.new {
        attr_accessor :close_called
        def initialize; @close_called = false; end
        def each; %w{ hi mom }.each { |x| yield x }; end
      }.new

      app = Rack::Lock.new(lambda { |inner_env| [200, { "content-type" => "text/plain" }, response] })
      body = app.call(env)[2]
      body.must_be_same_as response
      list = []
      body.each { |x| list << x }
      list.must_equal %w{ hi mom }
    end

    it 'pass to_path through' do
      lock = Lock.new
      env  = Rack::MockRequest.env_for("/")

      res = ['Hello World']
      def res.to_path ; "/tmp/hello.txt" ; end

      app = Rack::Lock.new(lambda { |inner_env| [200, { "content-type" => "text/plain" }, res] }, lock)
      body = app.call(env)[2]

      body.must_respond_to :to_path
      body.to_path.must_equal "/tmp/hello.txt"
    end

    it 'not expose to_path if body does not implement it' do
      env = Rack::MockRequest.env_for("/")

      res = ['Hello World']

      app = lock_app(lambda { |inner_env| [200, { "content-type" => "text/plain" }, res] })
      body = app.call(env)[2]

      body.wont_respond_to :to_path
    end
  end

  it "unlock before the response body is streamed" do
    lock     = Lock.new
    env      = Rack::MockRequest.env_for("/")
    response = Object.new
    app      = Rack::Lock.new(lambda { |inner_env| [200, { "content-type" => "text/plain" }, response] }, lock)
    lock.synchronized.must_equal false
    returned = app.call(env)
    lock.synchronized.must_equal false
    returned[2].must_be_same_as response
  end

  it "return value from app" do
    env  = Rack::MockRequest.env_for("/")
    body = [200, { "content-type" => "text/plain" }, %w{ hi mom }]
    app  = lock_app(lambda { |inner_env| body })

    res = app.call(env)
    res[0].must_equal body[0]
    res[1].must_equal body[1]
    res[2].to_enum.to_a.must_equal ["hi", "mom"]
  end

  it "lock while the app is invoked and unlock when it returns" do
    lock = Lock.new
    env = Rack::MockRequest.env_for("/")
    held_while_inside = nil
    app = lock_app(lambda { |inner_env| held_while_inside = lock.synchronized; [200, { "content-type" => "text/plain" }, %w{ a b c }] }, lock)
    lock.synchronized.must_equal false
    app.call(env)
    held_while_inside.must_equal true
    lock.synchronized.must_equal false
  end

  it "unlock if the app raises" do
    lock = Lock.new
    env = Rack::MockRequest.env_for("/")
    app = lock_app(lambda { raise Exception }, lock)
    lambda { app.call(env) }.must_raise Exception
    lock.synchronized.must_equal false
  end

  it "unlock if the app throws" do
    lock = Lock.new
    env = Rack::MockRequest.env_for("/")
    app = lock_app(lambda {|_| throw :bacon }, lock)
    lambda { app.call(env) }.must_throw :bacon
    lock.synchronized.must_equal false
  end

  it 'not unlock if an error is raised before the mutex is locked' do
    lock = Class.new do
      def initialize() @unlocked = false end
      def unlocked?() @unlocked end
      def lock() raise Exception end
      def unlock() @unlocked = true end
    end.new
    env = Rack::MockRequest.env_for("/")
    app = lock_app(proc { [200, { "content-type" => "text/plain" }, []] }, lock)
    lambda { app.call(env) }.must_raise Exception
    lock.unlocked?.must_equal false
  end

  it "unlock if an exception occurs before returning" do
    lock = Lock.new
    env  = Rack::MockRequest.env_for("/")
    app  = lock_app(proc { [].freeze }, lock)
    lambda { app.call(env) }.must_raise Exception
    lock.synchronized.must_equal false
  end

  it "not replace the environment" do
    env  = Rack::MockRequest.env_for("/")
    app  = lock_app(lambda { |inner_env| [200, { "content-type" => "text/plain" }, [inner_env.object_id.to_s]] })

    _, _, body = app.call(env)

    body.to_enum.to_a.must_equal [env.object_id.to_s]
  end

  it "not hold the mutex while response bodies are streamed" do
    inner = lambda do |env|
      if env["PATH_INFO"] == "/slow"
        body = Object.new
        def body.each
          3.times do
            sleep 0.05
            yield "x"
          end
        end
        [200, { "content-type" => "text/plain" }, body]
      else
        [200, { "content-type" => "text/plain" }, ["ok"]]
      end
    end

    app = Rack::Lock.new(inner, Mutex.new)

    slow = Array.new(3) do
      Thread.new do
        status, _, body = app.call(Rack::MockRequest.env_for("/slow"))
        body.each { }
        status
      end
    end

    sleep 0.02

    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    status, _, body = app.call(Rack::MockRequest.env_for("/fast"))
    body.each { }
    fast_elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

    status.must_equal 200
    fast_elapsed.must_be :<, 0.05
    slow.map(&:value).must_equal [200, 200, 200]
  end
end
