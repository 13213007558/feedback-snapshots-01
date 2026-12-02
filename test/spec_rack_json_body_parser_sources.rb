# frozen_string_literal: true

require 'minitest/autorun'
require 'rack/mock'
require 'rack/method_override'
require 'rack/contrib/json_body_parser'
require 'rack/contrib/nested_params'

describe "Rack::JSONBodyParser request body sources" do
  class RecordedInput
    attr_reader :reads, :bytes

    def initialize(string)
      @io = StringIO.new(string.b)
      @reads = 0
      @bytes = 0
    end

    def external_encoding
      @io.external_encoding
    end

    def read(*args)
      @reads += 1
      content = @io.read(*args)
      @bytes += content.bytesize if content
      content
    end

    def rewind
      unless @rewindable
        raise IOError, 'not rewindable'
      end

      @io.rewind
    end

    def gets(*args) @io.gets(*args) end
    def each(&block) @io.each(&block) end
    def close; end
    def size; @io.size end

    def method_missing(name, *args, &block)
      @io.send(name, *args, &block)
    end

    def respond_to_missing?(name, private = false)
      @io.respond_to?(name, private)
    end

    def make_rewindable
      @rewindable = true
    end
  end

  class Recorder
    attr_reader :calls, :params, :raw_body, :form_hash, :form_input,
                :reads_before_downstream, :bytes_before_downstream

    def call(env)
      @calls = (@calls || 0) + 1
      input = env[Rack::RACK_INPUT]
      @reads_before_downstream = input.reads if input.respond_to?(:reads)
      @bytes_before_downstream = input.bytes if input.respond_to?(:bytes)
      request = Rack::Request.new(env)
      @params = request.params
      @form_hash = env[Rack::RACK_REQUEST_FORM_HASH]
      @form_input = env[Rack::RACK_REQUEST_FORM_INPUT]
      @raw_body = rewind(replayable_input(env))
      [200, {}, ['ok']]
    end

    private

    def rewind(input)
      input.rewind
      input.read
    end

    def replayable_input(env)
      env[Rack::RACK_REQUEST_FORM_INPUT] || env[Rack::RACK_INPUT]
    end
  end

  def env_for(body, content_type)
    input = RecordedInput.new(body)
    input.make_rewindable
    env = Rack::MockRequest.env_for('/', method: 'POST', 'CONTENT_TYPE' => content_type)
    env[Rack::RACK_INPUT] = input
    env['CONTENT_LENGTH'] = body.bytesize.to_s
    [env, input]
  end

  def build(recorder, first, second = nil)
    app = recorder
    app = first.new(app) if first
    app = second.new(app) if second
    app
  end

  def assert_common(env, input, recorder, expected)
    _(recorder.params).must_equal expected[:params]
    _(recorder.raw_body).must_equal expected[:raw_body]
    _(recorder.reads_before_downstream).must_equal expected[:reads]
    _(recorder.bytes_before_downstream).must_equal expected[:bytes]
  end

  def assert_rejected(env, input, recorder)
    _(env).must_be_kind_of Hash
    _(recorder.calls).must_be_nil
    _(input.reads).must_equal 1
  end

  describe "Rack::JSONBodyParser only" do
    specify "parses fresh JSON once and preserves raw bytes" do
      env, input = env_for('{"key":"value"}', 'application/json')
      recorder = Recorder.new
      response = Rack::JSONBodyParser.new(recorder).call(env)

      _(response[0]).must_equal 200
      assert_common(env, input, recorder,
                    params: { 'key' => 'value' },
                    raw_body: '{"key":"value"}',
                    reads: 1,
                    bytes: '{"key":"value"}'.bytesize)
    end

    specify "keeps Rack's cached form parameters" do
      env, input = env_for('key=one', 'application/x-www-form-urlencoded')
      recorder = Recorder.new
      response = Rack::JSONBodyParser.new(recorder).call(env)

      _(response[0]).must_equal 200
      assert_common(env, input, recorder,
                    params: { 'key' => 'one' },
                    raw_body: 'key=one',
                    reads: 0,
                    bytes: 0)
    end

    specify "rejects a bad JSON body without calling downstream" do
      env, input = env_for('{"key":', 'application/json')
      recorder = Recorder.new
      response = Rack::JSONBodyParser.new(recorder).call(env)

      _(response[0]).must_equal 400
      assert_rejected(env, input, recorder)
    end
  end

  describe "Rack::JSONBodyParser > Rack::NestedParams" do
    specify "parses fresh JSON once and preserves raw bytes" do
      env, input = env_for('{"key":"value"}', 'application/json')
      recorder = Recorder.new
      response = build(recorder, Rack::JSONBodyParser, Rack::NestedParams).call(env)

      _(response[0]).must_equal 200
      assert_common(env, input, recorder,
                    params: { 'key' => 'value' },
                    raw_body: '{"key":"value"}',
                    reads: 1,
                    bytes: '{"key":"value"}'.bytesize)
    end

    specify "keeps Rack's cached form parameters" do
      env, input = env_for('key=one', 'application/x-www-form-urlencoded')
      recorder = Recorder.new
      response = build(recorder, Rack::JSONBodyParser, Rack::NestedParams).call(env)

      _(response[0]).must_equal 200
      assert_common(env, input, recorder,
                    params: { 'key' => 'one' },
                    raw_body: 'key=one',
                    reads: 1,
                    bytes: 'key=one'.bytesize)
    end

    specify "rejects a bad JSON body without calling downstream" do
      env, input = env_for('{"key":', 'application/json')
      recorder = Recorder.new
      response = build(recorder, Rack::JSONBodyParser, Rack::NestedParams).call(env)

      _(response[0]).must_equal 400
      assert_rejected(env, input, recorder)
    end
  end

  describe "Rack::NestedParams > Rack::JSONBodyParser" do
    specify "parses fresh JSON once and preserves raw bytes" do
      env, input = env_for('{"key":"value"}', 'application/json')
      recorder = Recorder.new
      response = build(recorder, Rack::NestedParams, Rack::JSONBodyParser).call(env)

      _(response[0]).must_equal 200
      assert_common(env, input, recorder,
                    params: { 'key' => 'value' },
                    raw_body: '{"key":"value"}',
                    reads: 1,
                    bytes: '{"key":"value"}'.bytesize)
    end

    specify "NestedParams consumes the form before JSONBodyParser sees it" do
      env, input = env_for('key=one', 'application/x-www-form-urlencoded')
      recorder = Recorder.new
      response = build(recorder, Rack::NestedParams, Rack::JSONBodyParser).call(env)

      _(response[0]).must_equal 200
      assert_common(env, input, recorder,
                    params: { 'key' => 'one' },
                    raw_body: 'key=one',
                    reads: 1,
                    bytes: 'key=one'.bytesize)
    end

    specify "rejects a bad JSON body without calling downstream" do
      env, input = env_for('{"key":', 'application/json')
      recorder = Recorder.new
      response = build(recorder, Rack::NestedParams, Rack::JSONBodyParser).call(env)

      _(response[0]).must_equal 400
      assert_rejected(env, input, recorder)
    end
  end

  describe "the trusted Rack entry point" do
    specify "reuses parsed form fields without rereading the body" do
      env, input = env_for('key=one', 'application/x-www-form-urlencoded')
      recorder = Recorder.new
      response = Rack::MethodOverride.new(Rack::JSONBodyParser.new(recorder)).call(env)

      _(response[0]).must_equal 200
      assert_common(env, input, recorder,
                    params: { 'key' => 'one' },
                    raw_body: 'key=one',
                    reads: 1,
                    bytes: 'key=one'.bytesize)
    end
  end

  describe "source precedence" do
    specify "prefers cached Rack fields over JSON parsing" do
      env, input = env_for('{"same":"json"}', 'application/json')
      env[Rack::RACK_REQUEST_FORM_HASH] = { 'same' => 'form' }
      parser_calls = 0
      recorder = Recorder.new
      response = Rack::JSONBodyParser.new(recorder, &->(_body) { parser_calls += 1 }).call(env)

      _(response[0]).must_equal 200
      _(recorder.params).must_equal('same' => 'form')
      _(parser_calls).must_equal 0
      _(recorder.reads_before_downstream).must_equal 0
    end

    specify "parses a fresh stream even when Rack only cached an empty sentinel" do
      env, input = env_for('{"same":"json"}', 'application/json')
      env[Rack::RACK_REQUEST_FORM_HASH] = {}
      recorder = Recorder.new
      response = Rack::JSONBodyParser.new(recorder).call(env)

      _(response[0]).must_equal 200
      _(recorder.params).must_equal('same' => 'json')
      _(recorder.reads_before_downstream).must_equal 1
    end
  end

  describe "unparseable input" do
    specify "does not reach downstream and leaves no partial parameters" do
      env, input = env_for('{"key":', 'application/json')
      recorder = Recorder.new
      response = Rack::JSONBodyParser.new(recorder).call(env)

      _(response[0]).must_equal 400
      _(recorder.calls).must_be_nil
      _(env[Rack::RACK_REQUEST_FORM_HASH]).must_be_nil
      _(env[Rack::RACK_REQUEST_FORM_INPUT]).must_be_nil
      _(input.reads).must_equal 1
    end
  end
end
