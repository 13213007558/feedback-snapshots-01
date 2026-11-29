# frozen_string_literal: true

require "hanami/router"
require "rack/mock"

RSpec.describe "Hanami::Router#match_route" do
  subject(:router) { Hanami::Router.new(&routes) }

  let(:routes) do
    proc do
      get "/books/:id", to: "books.show"
      post "/books/:id", to: "books.update", id: /\d+/
      mount ->(*) { [200, {}, ["files"]] }, at: "/files"
      get "/*any", to: "fallback"
    end
  end

  it "returns the route recorded for the request's real match" do
    route = router.match_route(Rack::MockRequest.env_for("/books/23"))

    expect(route.http_method).to eq("GET")
    expect(route.path).to eq("/books/:id")
    expect(route.endpoint).to eq("books.show")
    expect(route.params).to eq({"id" => "23"})
    expect(route).to be_routable
  end

  it "matches on the request's HTTP method" do
    route = router.match_route(Rack::MockRequest.env_for("/books/23", method: "PATCH"))

    expect(route).not_to be_routable
  end

  it "honours route constraints" do
    posts = router.match_route(Rack::MockRequest.env_for("/books/abc", method: "POST"))
    numbers = router.match_route(Rack::MockRequest.env_for("/books/23", method: "POST"))

    expect(posts).not_to be_routable
    expect(numbers.path).to eq("/books/:id")
  end

  it "reports mounted apps by their recorded mount path" do
    route = router.match_route(Rack::MockRequest.env_for("/files/a/b"))
    mount = router.routes.find { |recorded| recorded.path == "/files" }

    expect(route.path).to eq("/files")
    expect(route.endpoint).to be(mount.to)
  end

  it "reports globbed routes" do
    route = router.match_route(Rack::MockRequest.env_for("/other/q"))

    expect(route.path).to eq("/*any")
    expect(route.params).to eq({"any" => "other/q"})
  end

  it "leaves PATH_INFO and SCRIPT_NAME untouched for mounted apps" do
    env = Rack::MockRequest.env_for("/files/a/b")

    router.match_route(env)

    expect(env["PATH_INFO"]).to eq("/files/a/b")
    expect(env["SCRIPT_NAME"]).to eq("")
  end

  it "never reads the request body" do
    input = StringIO.new("title=Hello")
    env = Rack::MockRequest.env_for("/books/23", method: "POST")
    env["rack.input"] = input

    expect(input).not_to receive(:read)

    router.match_route(env)
  end

  it "resolves each request exactly as #call dispatches it" do
    calls = []
    endpoint = ->(name) { ->(env) { calls << [name, env["REQUEST_METHOD"], env["PATH_INFO"]]; [200, {}, [name]] } }

    resolving_router = Hanami::Router.new do
      get "/books/:id", to: endpoint.call("books.show")
      post "/books/:id", to: endpoint.call("books.update"), id: /\d+/
      mount endpoint.call("files"), at: "/files"
      get "/*any", to: endpoint.call("fallback")
    end

    [
      ["GET", "/books/23", "books.show"],
      ["POST", "/books/23", "books.update"],
      ["POST", "/books/abc", nil],
      ["GET", "/files/a/b", "files"],
      ["GET", "/unknown/path", "fallback"],
      ["PATCH", "/books/23", nil]
    ].each do |method, path, expected|
      calls.clear
      env = Rack::MockRequest.env_for(path, method: method)
      matched = resolving_router.match_route(env)

      resolving_router.call(env)

      expect(matched.routable?).to eq(!expected.nil?)
      expect(calls.map(&:first)).to eq(Array(expected))
    end
  end
end
