# frozen_string_literal: true

require "hanami/router"
require "hanami/middleware/body_parser"
require "rack/mock"
require "stringio"

RSpec.describe Hanami::Middleware::BodyParser::Scoped do
  # Stands in for a deployer's custom parser: it records every body it is given, so a test can
  # tell whether the "approved" parser ran for a request.
  let(:parser_class) do
    Class.new(Hanami::Middleware::BodyParser::Parser) do
      attr_reader :parsed

      def self.media_types = ["application/x-www-form-urlencoded"]
      alias_method :mime_types, :media_types

      def initialize(...)
        super
        @parsed = []
      end

      def parse(body, env)
        @parsed << [body, env["PATH_INFO"]]
        {"approved" => body}
      end
    end
  end

  let(:parser) { parser_class.new }

  # What the endpoint sees before any business logic runs.
  let(:observed) { [] }

  let(:router) do
    seen = observed

    Hanami::Router.new do
      scope "admin" do
        post "/reports", to: ->(env) {
          seen << {
            path: env["PATH_INFO"],
            approval: env["router.body_parser_approval"],
            reads: env["router.body_parser_reads"],
            rewound: env["router.body_parser_rewound"],
            params: env["router.params"]
          }
          [200, {}, ["admin"]]
        }
      end

      post "/public/reports", to: ->(env) {
        seen << {
          path: env["PATH_INFO"],
          approval: env["router.body_parser_approval"],
          reads: env["router.body_parser_reads"],
          rewound: env["router.body_parser_rewound"],
          params: env["router.params"]
        }
        [200, {}, ["public"]]
      }
    end
  end

  let(:middleware) do
    described_class.new(router, router: router).tap do |mw|
      mw.approve("/admin", parser: parser, generation: 1)
    end
  end

  def request(path, body: "title=Hello&amount=2")
    middleware.call(
      Rack::MockRequest.env_for(
        path,
        method: "POST",
        input: body,
        "CONTENT_TYPE" => "application/x-www-form-urlencoded; charset=utf-8"
      )
    )
  end

  it "parses the body through the approved parser inside the approved subtree" do
    status, _, = request("/admin/reports")

    expect(status).to eq(200)
    expect(parser.parsed).to eq([["title=Hello&amount=2", "/admin/reports"]])
    expect(observed.last[:params]).to eq(approved: "title=Hello&amount=2")
  end

  it "leaves the other entry point to the router's default form handling" do
    status, _, = request("/public/reports")

    expect(status).to eq(200)
    expect(parser.parsed).to be_empty
    expect(observed.last[:params]).to eq(title: "Hello", amount: "2")
  end

  it "records which approval was consulted and how much the stream was read" do
    request("/admin/reports")
    request("/public/reports")

    approved, plain = observed

    expect(approved[:approval]).to eq(scope: "/admin", generation: 1, parser: parser_class.name)
    expect(approved[:reads]).to eq(1)
    expect(approved[:rewound]).to be(true)

    expect(plain[:approval]).to be_nil
    expect(plain[:reads]).to eq(0)
    expect(plain[:rewound]).to be_nil
  end

  it "does not mistake a sibling path for the approved subtree" do
    status, _, = request("/admin2/reports")

    expect(status).to eq(404)
    expect(parser.parsed).to be_empty
    expect(observed).to be_empty
  end

  it "does not fall back to the approval for a path trick that does not route inside the subtree" do
    ["/admin/reports/", "/admin//reports", "/admin/./reports", "/admin/../public/reports", "/admin%2Freports"].each do |path|
      request(path)

      expect(parser.parsed).to be_empty
    end
  end

  it "does not parse a media type the approved parser does not handle" do
    middleware.call(
      Rack::MockRequest.env_for(
        "/admin/reports",
        method: "POST",
        input: %({"title":"Hello"}),
        "CONTENT_TYPE" => "application/json"
      )
    )

    expect(parser.parsed).to be_empty
    expect(observed.last[:params]).to eq({})
  end

  describe "approval generations" do
    it "replays the same request through a replacement approval" do
      old_parser = parser
      new_parser = parser_class.new

      request("/admin/reports")
      expect(old_parser.parsed.length).to eq(1)

      middleware.approve("/admin", parser: new_parser, generation: 2)

      request("/admin/reports")

      expect(old_parser.parsed.length).to eq(1)
      expect(new_parser.parsed).to eq([["title=Hello&amount=2", "/admin/reports"]])
      expect(observed.last[:approval]).to eq(scope: "/admin", generation: 2, parser: parser_class.name)
    end

    it "no longer consults the withdrawn parser for the approved subtree" do
      withdrawn = parser
      middleware.approve("/admin", parser: parser_class.new, generation: 2)

      request("/admin/reports")

      expect(withdrawn.parsed).to be_empty
    end

    it "keeps approvals for other subtrees across a replacement" do
      middleware.approve("/public", parser: parser_class.new, generation: 1)

      middleware.approve("/admin", parser: parser_class.new, generation: 2)

      expect(middleware.approvals.to_a.map(&:scope)).to eq(["/public", "/admin"])
    end
  end
end
