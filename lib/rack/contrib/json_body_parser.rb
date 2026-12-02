# frozen_string_literal: true

require 'json'
require 'stringio'

module Rack
  # A Rack middleware that makes JSON-encoded request bodies available in the
  # request.params hash. By default it parses POST, PATCH, and PUT requests
  # whose media type is <tt>application/json</tt>. You can configure it to match
  # any verb or media type via the <tt>:verbs</tt> and <tt>:media</tt> options.
  #
  # When an earlier Rack component (such as <tt>Rack::MethodOverride</tt>) has
  # already parsed the request body, its cached parameters are used as-is and
  # the consumed stream is not read again. Otherwise the body is read once and
  # made available downstream without leaving partial parameters behind if
  # parsing fails.
  #
  #
  # == Examples:
  #
  # === Parse POST and GET requests only
  #   use Rack::JSONBodyParser, verbs: ['POST', 'GET']
  #
  # === Parse POST|PATCH|PUT requests whose content-type matches 'json'
  #   use Rack::JSONBodyParser, media: /json/
  #
  # === Parse POST requests whose content-type is 'application/json' or 'application/vnd+json'
  #   use Rack::JSONBodyParser, verbs: ['POST'], media: ['application/json', 'application/vnd.api+json']
  #
  class JSONBodyParser
    CONTENT_TYPE_MATCHERS = {
      String => lambda { |option, header|
        Rack::MediaType.type(header) == option
      },
      Array => lambda { |options, header|
        media_type = Rack::MediaType.type(header)
        options.any? { |opt| media_type == opt }
      },
      Regexp => lambda {
        if //.respond_to?(:match?)
          # Use Ruby's fast regex matcher when available
          ->(option, header) { option.match? header }
        else
          # Fall back to the slower matcher for rubies older than 2.4
          ->(option, header) { option.match header }
        end
      }.call(),
    }.freeze

    DEFAULT_PARSER = ->(body) { JSON.parse(body, create_additions: false) }

    def initialize(
      app,
      verbs: %w[POST PATCH PUT],
      media: 'application/json',
      &block
    )
      @app = app
      @verbs, @media = verbs, media
      @matcher = CONTENT_TYPE_MATCHERS.fetch(@media.class)
      @parser = block || DEFAULT_PARSER
    end

    def call(env)
      begin
        if @verbs.include?(env[Rack::REQUEST_METHOD]) &&
           @matcher.call(@media, env['CONTENT_TYPE'])

          update_form_hash_with_json_body(env)
        end
      rescue ParserError
        body = { error: 'Failed to parse body as JSON' }.to_json
        header = { 'content-type' => 'application/json' }
        return Rack::Response.new(body, 400, header).finish
      end
      @app.call(env)
    end

    private

    class ParserError < StandardError; end

    # Rack's params cache is authoritative when a trusted Rack entry point
    # (for example Rack::MethodOverride) has already parsed the body into actual
    # fields.  Rack also writes an empty hash when a non-form media type is
    # requested through Rack::Request#POST, so an empty cache is only a sentinel
    # and does not mean the JSON body has been consumed.
    #
    # Otherwise the stream is still unread: consume it exactly once, parse it,
    # and stage all cache updates together so a failure cannot leave downstream
    # with half-normalized parameters.
    def update_form_hash_with_json_body(env)
      # If another Rack component already parsed the body, expose its result
      # instead of parsing the stream again.
      if env[Rack::RACK_REQUEST_FORM_HASH].to_h.any?
        preserve_form_body(env)
        return
      end

      body = env[Rack::RACK_INPUT]
      return unless body

      begin
        body_content = body.read
      rescue IOError
        # The body was consumed but not committed to Rack's form cache.
        # It cannot be interpreted as JSON without re-reading it.
        return
      end

      return if body_content.nil? || body_content.empty?

      begin
        parsed_body = @parser.call(body_content)
      rescue StandardError
        raise ParserError
      end

      rewindable_body = rewindable(body, body_content)
      env[Rack::RACK_INPUT] = rewindable_body if rewindable_body != body
      env[Rack::RACK_REQUEST_FORM_INPUT] = rewindable_body
      env[Rack::RACK_REQUEST_FORM_HASH] = parsed_body
    end

    def preserve_form_body(env)
      rewound = env[Rack::RACK_REQUEST_FORM_INPUT]
      rewound = env[Rack::RACK_INPUT] if !rewound && env[Rack::RACK_INPUT]

      if rewound && rewinds?(rewound)
        env[Rack::RACK_INPUT] = rewound
        env[Rack::RACK_REQUEST_FORM_INPUT] ||= rewound
      elsif (vars = env[Rack::RACK_REQUEST_FORM_VARS])
        replacement = StringIO.new(vars, 'rb')
        env[Rack::RACK_INPUT] = replacement
        env[Rack::RACK_REQUEST_FORM_INPUT] = replacement
      end
    end

    def rewindable(body, body_content)
      return body if body.respond_to?(:rewind) && rewinds?(body)

      StringIO.new(body_content, 'rb')
    end

    def rewinds?(body)
      body.rewind
      true
    rescue IOError
      false
    end
  end
end
