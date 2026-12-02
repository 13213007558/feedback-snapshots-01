# frozen_string_literal: true

require 'minitest/autorun'
require 'rack/mock'
require 'rack/contrib/json_body_parser'

describe Rack::JSONBodyParser do

  def app
   ->(env) { [200, {}, [Rack::Request.new(env).params.to_s]] }
  end

  def mock_env(input: '{"key": "value"}', type: 'application/json')
    headers = if type
                { input: input, 'REQUEST_METHOD' => 'POST', 'CONTENT_TYPE' => type }
              else
                { input: input, 'REQUEST_METHOD' => 'POST' }
              end

    Rack::MockRequest.env_for '/', headers
  end

  def create_parser(app, **args, &block)
    Rack::Lint.new(Rack::JSONBodyParser.new(app, **args, &block))
  end

  specify "should parse 'application/json' requests" do
    res = create_parser(app).call(mock_env)
    _(res[2].to_enum.to_a.join).must_equal '{"key"=>"value"}'
  end

  specify "should parse 'application/json; charset=utf-8' requests" do
    env = mock_env(type: 'application/json; charset=utf-8')
    res = create_parser(app).call(env)
    _(res[2].to_enum.to_a.join).must_equal '{"key"=>"value"}'
  end

  specify "should parse 'application/json' requests with an empty body" do
    res = create_parser(app).call(mock_env(input: ''))
    _(res[2].to_enum.to_a.join).must_equal '{}'
  end

  specify "shouldn't affect form-urlencoded requests" do
    env = mock_env(input: 'key=value', type: 'application/x-www-form-urlencoded')
    res = create_parser(app).call(env)
    _(res[2].to_enum.to_a.join).must_equal '{"key"=>"value"}'
  end

  specify "should not parse non-json media types" do
    env = mock_env(type: 'text/plain')
    res = create_parser(app).call(env)
    _(res[2].to_enum.to_a.join).must_equal '{}'
  end

  specify "shouldn't parse or error when CONTENT_TYPE is nil" do
    env = mock_env(type: nil)
    res = create_parser(app).call(env)
    _(res[2].to_enum.to_a.join).must_equal %Q({"{\\"key\\": \\"value\\"}"=>nil})
  end

  specify "should not rescue JSON:ParserError raised by the app" do
    env = mock_env
    app = ->(env) { raise JSON::ParserError }
    _( -> { create_parser(app).call(env) }).must_raise JSON::ParserError
  end

  specify "should rescue StandardError subclasses raised by the parser" do
    class CustomParserError < StandardError; end

    parser = create_parser(app) do |_body|
      raise CustomParserError.new
    end

    res = parser.call(mock_env)
    _(res[0]).must_equal 400
  end

  describe "contradiction between body and type" do
    specify "should return bad request with a JSON-encoded error message" do
      env = mock_env(input: 'This is not JSON')
      status, headers, body = create_parser(app).call(env)
      _(status).must_equal 400
      _(headers['Content-Type']).must_equal 'application/json'
      body.each { |part| _(JSON.parse(part)['error']).wont_be_nil }
    end
  end

  describe "with configuration" do
    specify "should use a given block to parse the JSON body" do
      parser = create_parser(app) do |body|
        { 'payload' => JSON.parse(body) }
      end
      res = parser.call(mock_env)
      _(res[2].to_enum.to_a.join).must_equal '{"payload"=>{"key"=>"value"}}'
    end

    specify "should accept an array of HTTP verbs to parse" do
      env = mock_env.merge('REQUEST_METHOD' => 'GET')
      parser = create_parser(app, verbs: %w[GET])

      res = parser.call(env)
      _(res[2].to_enum.to_a.join).must_equal '{"key"=>"value"}'

      res = parser.call(mock_env)
      _(res[2].to_enum.to_a.join).must_equal '{}'
    end

    specify "should accept an Array of media-types to parse" do
      parser = create_parser(app, media: ['application/json', 'text/plain'])
      env = mock_env(type: 'text/plain')
      res = parser.call(env)
      _(res[2].to_enum.to_a.join).must_equal '{"key"=>"value"}'

      html_env = mock_env(type: 'text/html')
      res = parser.call(html_env)
      _(res[2].to_enum.to_a.join).must_equal '{}'
    end

    specify "should accept a Regexp as a media-type matcher" do
      parser = create_parser(app, media: /json/)
      env = mock_env(type: 'weird/json.odd')
      res = parser.call(env)
      _(res[2].to_enum.to_a.join).must_equal '{"key"=>"value"}'
    end

    specify "should accept a String as a media-type matcher" do
      parser = create_parser(app, media: 'application/vnd.api+json')
      env = mock_env(type: 'application/vnd.api+json')
      res = parser.call(env)
      _(res[2].to_enum.to_a.join).must_equal '{"key"=>"value"}'
    end
  end
  describe "request body sources" do
    class ReadRecorder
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
    end

    class BodyRecorder
      attr_reader :calls, :params, :form_hash, :reads_before_downstream,
                  :bytes_before_downstream

      def initialize
        @calls = 0
      end

      def call(env)
        @calls += 1
        input = env[Rack::RACK_INPUT]
        @reads_before_downstream = input.reads if input.respond_to?(:reads)
        @bytes_before_downstream = input.bytes if input.respond_to?(:bytes)
        request = Rack::Request.new(env)
        @params = request.params
        @form_hash = env[Rack::RACK_REQUEST_FORM_HASH]
        [200, {}, ['ok']]
      end
    end

    def env_with_recorder(body, content_type)
      input = ReadRecorder.new(body)
      env = Rack::MockRequest.env_for('/', method: 'POST', 'CONTENT_TYPE' => content_type)
      env[Rack::RACK_INPUT] = input
      env['CONTENT_LENGTH'] = body.bytesize.to_s
      [env, input]
    end

    specify "parses a fresh JSON request from rack.input exactly once" do
      env, input = env_with_recorder('{"key":"value"}', 'application/json')
      recorder = BodyRecorder.new
      response = Rack::JSONBodyParser.new(recorder).call(env)

      _(response[0]).must_equal 200
      _(recorder.params).must_equal('key' => 'value')
      _(recorder.form_hash).must_equal('key' => 'value')
      _(recorder.reads_before_downstream).must_equal 1
      _(recorder.bytes_before_downstream).must_equal '{"key":"value"}'.bytesize
    end

    specify "preserves the body when rack.input cannot be rewound" do
      input = ReadRecorder.new('{"key":"value"}')
      input.define_singleton_method(:rewind) { raise IOError, 'not rewindable' }
      env = Rack::MockRequest.env_for('/', method: 'POST', 'CONTENT_TYPE' => 'application/json')
      env[Rack::RACK_INPUT] = input
      env['CONTENT_LENGTH'] = '{"key":"value"}'.bytesize.to_s
      recorder = BodyRecorder.new
      Rack::JSONBodyParser.new(recorder).call(env)

      _(recorder.params).must_equal('key' => 'value')
      _(env[Rack::RACK_REQUEST_FORM_INPUT]).must_respond_to :rewind
      _(env[Rack::RACK_REQUEST_FORM_INPUT].read).must_equal '{"key":"value"}'
    end

    specify "rejects unparseable JSON without leaking parameters" do
      env, input = env_with_recorder('{"key":', 'application/json')
      recorder = BodyRecorder.new
      response = Rack::JSONBodyParser.new(recorder).call(env)

      _(response[0]).must_equal 400
      _(recorder.calls).must_equal 0
      _(recorder.params).must_be_nil
      _(env[Rack::RACK_REQUEST_FORM_HASH]).must_be_nil
      _(input.reads).must_equal 1
    end
  end
end
