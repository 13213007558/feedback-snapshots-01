# frozen_string_literal: true

# Demonstrates a custom body parser whose use is approved for only one route subtree.
#
# Run from the repository root:
#
#   sh .feedback/ruby-env.sh ruby demo/scoped_body_parser/demo.rb

$LOAD_PATH.unshift File.expand_path("../../lib", __dir__)

require "hanami/router"
require "hanami/middleware/body_parser"
require "rack"
require "stringio"

module Demo
  # A counting request body, so the demo can report how often a request stream was read.
  class CountingInput < StringIO
    attr_reader :reads, :rewinds

    def initialize(...)
      super
      @reads = 0
      @rewinds = 0
    end

    def read(...)
      @reads += 1
      super
    end

    def rewind
      @rewinds += 1
      super
    end
  end

  # The custom parser a deployment would plug in. It records every body it is asked to parse.
  class LedgerParser < Hanami::Middleware::BodyParser::Parser
    attr_reader :parsed

    def self.media_types = ["application/x-www-form-urlencoded"]

    def initialize(...)
      super
      @parsed = []
    end

    def parse(body, env)
      @parsed << [body, env["PATH_INFO"]]
      {"approved" => body}
    end
  end

  # Records what the endpoint sees before any business logic runs.
  class Observations
    attr_reader :entries

    def initialize
      @entries = []
    end

    def record(route)
      lambda do |env|
        @entries << {
          route: route,
          approval: env["router.body_parser_approval"],
          middleware_reads: env["router.body_parser_reads"],
          total_reads: env["rack.input"].reads,
          rewound: env["router.body_parser_rewound"],
          params: env["router.params"]
        }
        [200, {"content-type" => "text/plain"}, [route]]
      end
    end
  end

  class Scenario
    FORM_BODY = "title=Hello&amount=2"
    CONTENT_TYPE = "application/x-www-form-urlencoded; charset=utf-8"

    def initialize
      @observations = Observations.new
      observations = @observations

      @router = Hanami::Router.new do
        scope "admin" do
          post "/reports", to: observations.record("admin/reports")
        end

        post "/public/reports", to: observations.record("public/reports")
      end

      @generation_one_parser = LedgerParser.new
      @generation_two_parser = LedgerParser.new

      @middleware = Hanami::Middleware::BodyParser::Scoped.new(@router, router: @router)
      @middleware.approve("/admin", parser: @generation_one_parser, generation: 1)
    end

    def run
      check("approved route, generation 1", call("/admin/reports")) do
        entry = observations.entries.last

        report(entry)
        expect("custom parser ran once", @generation_one_parser.parsed.length == 1)
        expect("middleware read the stream once", entry[:middleware_reads] == 1)
        expect("stream read exactly once in total", entry[:total_reads] == 1)
        expect("stream left rewound", entry[:rewound] == true)
        expect("approval generation", entry[:approval][:generation] == 1)
        expect("parser params", entry[:params] == {approved: FORM_BODY})
      end

      check("unapproved sibling route", call("/public/reports")) do
        entry = observations.entries.last

        report(entry)
        expect("custom parser not used", @generation_one_parser.parsed.length == 1)
        expect("stream not read by middleware", entry[:middleware_reads] == 0)
        expect("default handling still reads the stream once", entry[:total_reads] == 1)
        expect("no approval consulted", entry[:approval].nil?)
        expect("default form params", entry[:params] == {title: "Hello", amount: "2"})
      end

      check("look-alike sibling is not covered", call("/admin2/reports")) do
        expect("not routed", observations.entries.length == 2)
      end

      @middleware.approve("/admin", parser: @generation_two_parser, generation: 2)

      check("approved route, replays on generation 2", call("/admin/reports")) do
        entry = observations.entries.last

        report(entry)
        expect("old parser not consulted again", @generation_one_parser.parsed.length == 1)
        expect("new parser ran", @generation_two_parser.parsed.length == 1)
        expect("approval generation", entry[:approval][:generation] == 2)
        expect("middleware read the stream once", entry[:middleware_reads] == 1)
        expect("stream read exactly once in total", entry[:total_reads] == 1)
      end

      self
    end

    def success?
      @failures.empty?
    end

    private

    attr_reader :observations, :failures

    def call(path)
      input = CountingInput.new(FORM_BODY)
      env = Rack::MockRequest.env_for(path, method: "POST", "CONTENT_TYPE" => CONTENT_TYPE)
      env["rack.input"] = input
      status, _, body = @middleware.call(env)
      {status: status, body: body.join, input: input}
    end

    def check(label, result)
      @failures ||= []
      puts "\n#{label}: #{result[:status]} #{result[:body]}"
      yield if block_given?
    rescue StandardError => e
      @failures << "#{label}: #{e.message}"
      puts "  FAILED: #{e.message}"
    end

    def report(entry)
      puts "  approval=#{entry[:approval].inspect}"
      puts "  middleware_reads=#{entry[:middleware_reads]} total_reads=#{entry[:total_reads]} rewound=#{entry[:rewound].inspect}"
      puts "  params=#{entry[:params].inspect}"
    end

    def expect(description, condition)
      raise "#{description} failed" unless condition
    end
  end
end

scenario = Demo::Scenario.new.run

if scenario.success?
  puts "\nAll scoped body parser checks passed."
else
  abort "\nSome scoped body parser checks failed."
end
