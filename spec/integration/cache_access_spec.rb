# frozen_string_literal: true

require "rack/mock"

# Access-aware conditional GET.
#
# The same resource version is served throughout. Only the permission decision
# changes, so any difference in the final response comes from that decision.
module CacheAccess
  class Directory
    attr_accessor :approved

    def initialize(approved)
      @approved = approved
    end
  end

  class Show < Hanami::Action
    include Hanami::Action::Cache

    def initialize(directory:)
      @directory = directory
      super()
    end

    def handle(request, response)
      approved = @directory.approved
      representation = approved ? :detail : :summary

      if approved
        response.cache_control :private, :no_cache, max_age: 0
      else
        response.cache_control :public, max_age: 60
      end
      response.fresh(etag: "doc-7", variant: representation, vary: ["Authorization"])
      response.body = approved ? "detail" : "summary"
    end
  end

  def self.app(approved)
    Rack::MockRequest.new(Show.new(directory: Directory.new(approved)))
  end
end

RSpec.describe "HTTP cache with access-dependent representations" do
  let(:etag_header) { Hanami::Action::ETAG }
  let(:cache_control_header) { Hanami::Action::CACHE_CONTROL }
  let(:vary_header) { Hanami::Action::VARY }
  let(:diagnostic_header) { Hanami::Action::CACHE_DIAGNOSTIC }

  context "when permission is unchanged" do
    it "returns a real 304 for the matching representation" do
      app = CacheAccess.app(true)
      etag = app.get("/documents/7").headers.fetch(etag_header)

      response = app.get("/documents/7", "HTTP_IF_NONE_MATCH" => etag)

      expect(response.status).to eq(304)
      expect(response.headers.fetch(etag_header)).to eq(etag)
      expect(response.headers.fetch(diagnostic_header)).to eq("revalidate:hit")
    end
  end

  context "when permission is tightened" do
    it "does not validate an ETag issued for the previous representation" do
      app = CacheAccess.app(true)
      etag = app.get("/documents/7").headers.fetch(etag_header)

      app = CacheAccess.app(false)
      response = app.get("/documents/7", "HTTP_IF_NONE_MATCH" => etag)

      expect(response.status).to eq(200)
      expect(response.body).to eq("summary")
      expect(response.headers.fetch(etag_header)).to eq("doc-7.summary")
      expect(response.headers.fetch(diagnostic_header)).to eq("revalidate:variant_changed")
    end

    it "uses the policy of the representation actually served" do
      app = CacheAccess.app(true)
      etag = app.get("/documents/7").headers.fetch(etag_header)

      response = CacheAccess.app(false).get("/documents/7", "HTTP_IF_NONE_MATCH" => etag)

      expect(response.headers.fetch(cache_control_header)).to include("public")
      expect(response.headers.fetch(vary_header)).to eq("Authorization")
    end
  end

  context "when the public summary is unconditionally requested" do
    it "is publicly cacheable" do
      response = CacheAccess.app(false).get("/documents/7")

      expect(response.status).to eq(200)
      expect(response.headers.fetch(cache_control_header)).to eq("public, max-age=60")
    end

    it "returns a 304 for its own ETag" do
      app = CacheAccess.app(false)
      etag = app.get("/documents/7").headers.fetch(etag_header)

      response = app.get("/documents/7", "HTTP_IF_NONE_MATCH" => etag)

      expect(response.status).to eq(304)
      expect(response.headers.fetch(cache_control_header)).to eq("public, max-age=60")
    end
  end

  context "when a detail ETag is presented for the public representation" do
    it "treats it as a representation change, not a hit" do
      detail_etag = CacheAccess.app(true).get("/documents/7").headers.fetch(etag_header)

      response = CacheAccess.app(false).get("/documents/7", "HTTP_IF_NONE_MATCH" => detail_etag)

      expect(response.status).to eq(200)
      expect(response.headers.fetch(diagnostic_header)).to eq("revalidate:variant_changed")
    end
  end

  context "when the application already sets Vary" do
    it "merges the freshness dependencies instead of replacing them" do
      action = Class.new(Hanami::Action) do
        include Hanami::Action::Cache

        def handle(request, response)
          response.headers["Vary"] = "Accept-Encoding"
          response.fresh(etag: "doc-7", variant: :summary, vary: ["Authorization"])
          response.body = "summary"
        end
      end

      response = Rack::MockRequest.new(action.new).get("/documents/7")

      expect(response.headers.fetch(vary_header)).to eq("Accept-Encoding, Authorization")
    end
  end
end
