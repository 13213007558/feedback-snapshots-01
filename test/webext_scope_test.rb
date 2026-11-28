# frozen_string_literal: true

require_relative "helper"
require "sidekiq/web"
require "rack/mock"
require "rack/session"

# A help extension: its static guide is safe to publish, but its operational
# endpoints must wait for separate approval.
class ScopedHelpExt
  ROOT = File.expand_path("fixtures/helpext", __dir__)

  class << self
    attr_accessor :registered_called
  end

  def self.registered(app)
    self.registered_called = true
    app.get "/helpext/status" do
      [200, {"content-type" => "text/plain"}, ["help status"]]
    end
    app.post "/helpext/purge" do
      [200, {"content-type" => "text/plain"}, ["purged"]]
    end
  end
end

# The internal install of the same idea: the full version, registered under
# the existing rules with all capabilities.
class ScopedOpsExt
  ROOT = File.expand_path("fixtures/opext", __dir__)
  VIEWS = File.expand_path("fixtures/opext/views", __dir__)

  def self.registered(app)
    app.get "/opext" do
      erb :scoped_ops_console, views: VIEWS
    end
  end
end

# Fails after adding a tab, a locale, asset middleware and one route. None of
# that may survive; the installs registered earlier must be untouched.
class ScopedBrokenExt
  ROOT = File.expand_path("fixtures/brokenext", __dir__)

  def self.registered(app)
    app.get "/brokenext" do
      [200, {"content-type" => "text/plain"}, ["broken console"]]
    end
    raise "brokenext failed during registration"
  end
end

describe Sidekiq::Web::Config do
  RESOURCES = {
    "help guide (static asset)" => [:get, "/helpext/pages/guide.html", "<h1>HelpExt Guide</h1>"],
    "help status op (unapproved)" => [:get, "/helpext/status", nil],
    "help purge op (unapproved)" => [:post, "/helpext/purge", nil],
    "ops console (full install)" => [:get, "/opext", "Ops operations console"],
    "ops asset (full install)" => [:get, "/opext/css/ops.css", ".ops-console"],
    "broken console (failed reg)" => [:get, "/brokenext", nil],
    "broken asset (failed reg)" => [:get, "/brokenext/css/broken.css", nil]
  }.freeze

  before do
    @config = reset!
    ScopedHelpExt.registered_called = false
    @web_config = Sidekiq::Web.configure
    @web_state = {
      tabs: @web_config.tabs.dup,
      locales: @web_config.locales.dup,
      middlewares: @web_config.middlewares.dup,
      routes: Sidekiq::Web::Application.route_cache.transform_values(&:dup)
    }
    @web_config.middlewares.clear
    @web_config.use Rack::Session::Cookie, secrets: "35c5108120cb479eecb4e947e423cad6da6f38327cf0ebb323e30816d74fa01f"
    Sidekiq::Web::Action.allocate.clear_caches
  end

  after do
    @web_config.tabs.replace(@web_state[:tabs])
    @web_config.locales.replace(@web_state[:locales])
    @web_config.middlewares.replace(@web_state[:middlewares])
    Sidekiq::Web::Application.route_cache.each do |method, routes|
      routes.replace(@web_state[:routes][method])
    end
    Sidekiq::Web::Action.allocate.clear_caches
  end

  # Read the menu the way a browser sees it: parse the rendered navbar of the
  # dashboard, not the config hash.
  def rendered_menu(body)
    nav = body[/id="navbar-menu"(.*?)<\/header>/m, 1] or raise "dashboard rendered without a navbar"
    nav.scan(/<a href="([^"]*)">([^<]*)<\/a>/).to_h
  end

  # Rack probe of every resource plus the visible menu.
  def survey
    request = Rack::MockRequest.new(Sidekiq::Web.new)
    statuses = {}
    rendered = {}
    RESOURCES.each do |label, (verb, path, marker)|
      response = if verb == :post
        request.post(path, "HTTP_SEC_FETCH_SITE" => "same-origin")
      else
        request.get(path)
      end
      statuses[label] = response.status
      rendered[label] = marker.nil? || response.body.include?(marker)
    end
    dashboard = request.get("/")
    raise "dashboard returned #{dashboard.status}" unless dashboard.status == 200
    {statuses: statuses, rendered: rendered, menus: rendered_menu(dashboard.body)}
  end

  def print_survey(before, after)
    puts
    puts format("%-42s %6s %6s", "resource", "before", "after")
    before[:statuses].each_key do |label|
      puts format("%-42s %6s %6s", label, before[:statuses][label], after[:statuses][label])
    end
    puts "visible menu before: #{before[:menus].values.join(", ")}"
    puts "visible menu after:  #{after[:menus].values.join(", ")}"
  end

  it "scopes menu, routes and assets together and rolls back only the failed registration" do
    # Public install: help resources only. The operational endpoints stay
    # unmounted because :routes is not granted.
    Sidekiq::Web.configure do |cfg|
      cfg.register_extension(ScopedHelpExt,
        name: "helpext",
        tab: "Help",
        index: "helpext/pages/guide.html",
        root_dir: ScopedHelpExt::ROOT,
        asset_paths: ["pages"],
        capabilities: %i[menu assets])
    end

    help_only = survey
    assert_equal 200, help_only[:statuses]["help guide (static asset)"]
    assert help_only[:rendered]["help guide (static asset)"]
    assert_equal 404, help_only[:statuses]["help status op (unapproved)"]
    assert_equal 404, help_only[:statuses]["help purge op (unapproved)"]
    assert_equal "Help", help_only[:menus]["/helpext/pages/guide.html"]
    refute help_only[:menus].key?("/opext"), "the help-only install must not publish the ops menu"
    refute ScopedHelpExt.registered_called, "withholding :routes must not call the extension hook"

    # Internal install: the complete extension, existing registration rules.
    Sidekiq::Web.configure do |cfg|
      cfg.register_extension(ScopedOpsExt,
        name: "opext",
        tab: "Ops",
        index: "opext",
        root_dir: ScopedOpsExt::ROOT,
        asset_paths: ["css"])
    end

    before_failure = survey
    assert_equal [200, 404, 404, 200, 200, 404, 404], before_failure[:statuses].values
    assert before_failure[:rendered].values.all?
    assert_equal "Ops", before_failure[:menus]["/opext"]
    assert_equal "Help", before_failure[:menus]["/helpext/pages/guide.html"]

    error = assert_raises(RuntimeError) do
      Sidekiq::Web.configure do |cfg|
        cfg.register_extension(ScopedBrokenExt,
          name: "brokenext",
          tab: "Broken",
          index: "brokenext",
          root_dir: ScopedBrokenExt::ROOT,
          asset_paths: ["css"])
      end
    end
    assert_equal "brokenext failed during registration", error.message

    after_failure = survey
    print_survey(before_failure, after_failure)

    # Every surface of the failed registration is gone...
    refute_includes Sidekiq::Web.tabs.keys, "Broken"
    refute(Sidekiq::Web.locales.any? { |dir| dir.include?("brokenext") })
    refute(Sidekiq::Web.middlewares.any? { |(args, _)|
      args[0] == Rack::Static && Array(args[1][:urls]).include?("/brokenext/css")
    })
    refute(Sidekiq::Web::Application.route_cache[:get].any? { |route| route.pattern == "/brokenext" })

    # ...and nothing else changed: same statuses, same bodies, same menu.
    assert_equal before_failure, after_failure
    assert_equal [200, 404, 404, 200, 200, 404, 404], after_failure[:statuses].values
    assert after_failure[:rendered].values.all?
    assert_equal "Help", after_failure[:menus]["/helpext/pages/guide.html"]
    assert_equal "Ops", after_failure[:menus]["/opext"]
    refute after_failure[:menus].value?("Broken")
  end

  it "rejects unknown capabilities before changing any surface" do
    error = assert_raises(ArgumentError) do
      Sidekiq::Web.configure do |cfg|
        cfg.register_extension(ScopedOpsExt,
          name: "nope",
          tab: "Nope",
          index: "nope",
          capabilities: %i[menu bogus])
      end
    end
    assert_match(/unknown extension capabilities/, error.message)
    refute_includes Sidekiq::Web.tabs.keys, "Nope"
    refute(Sidekiq::Web::Application.route_cache[:get].any? { |route| route.pattern == "/nope" })
  end

  it "treats a missing scope as the full install" do
    Sidekiq::Web.configure do |cfg|
      cfg.register_extension(ScopedOpsExt,
        name: "opext",
        tab: "Ops",
        index: "opext",
        root_dir: ScopedOpsExt::ROOT,
        asset_paths: ["css"],
        capabilities: nil)
    end

    assert_equal "opext", Sidekiq::Web.tabs["Ops"]
    assert Sidekiq::Web.locales.any? { |dir| dir.include?("opext") }
    assert_equal 200, survey[:statuses]["ops console (full install)"]
  end
end
