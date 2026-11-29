# frozen_string_literal: true

# Access-aware conditional GET for a Hanami read route.
#
# The scenario:
#
#   * One read route (`GET /documents/7`) has two representations of the same
#     resource version: a public **summary** and an approved-users **detail**.
#   * A shared cache may store the public summary. It must never serve the
#     detail representation to an anonymous request.
#   * A conditional request from an approved user (or from a shared cache
#     revalidating on their behalf) carries the ETag of an older representation.
#     When access is revoked, the response must follow the *current* permission
#     decision: no 304, and the business must actually execute again.
#   * An unchanged permission must still produce a real 304 hit.
#
# Everything runs through `Rack::MockRequest` in memory. There is no server, no
# database, and no network. The same resource version (`v1`) is used throughout;
# only the access rule changes.
#
# The runnable example lives in `scenario.rb`; this file defines the reusable
# pieces. Run with:
#
#   sh .feedback/ruby-env.sh ruby demo/authorized_conditional_get/scenario.rb

require "hanami/action"
require "hanami/action/cache"
require "rack/mock"
require "rack/utils"

module AuthorizedConditionalGet
  VERSION = "v1"

  # A deliberately tiny resource store. The version never changes during the
  # demo: permission changes are what we vary.
  class Document
    attr_reader :version, :summary, :detail

    def initialize(version:, summary:, detail:)
      @version = version
      @summary = summary
      @detail = detail
    end
  end

  # The employee directory. `approved?` is the single access rule the route asks
  # about. It is mutated between phases to model a permission tightening or a
  # permission restore.
  class Directory
    def initialize(approved)
      @approved = approved
      @checks = []
    end

    def approved?(actor)
      @checks << actor
      @approved
    end

    def allow!
      @approved = true
    end

    def deny!
      @approved = false
    end

    def checks
      @checks.dup
    end
  end

  # Records the business work actually performed by the action. Tests use this
  # rather than inferring work from the response status.
  class WorkLog
    def initialize
      @entries = []
    end

    def record!(representation, version, actor)
      @entries << {representation: representation, version: version, actor: actor}
    end

    def entries
      @entries.dup
    end

    def last
      @entries.last
    end

    def reset!
      @entries.clear
    end
  end

  # The public-facing read action.
  #
  # The permission decision is made **before** any validator is set. The
  # representation it selects is part of the response's identity: it is the ETag
  # variant, and it decides the Cache-Control policy.
  class ShowDocument < Hanami::Action
    include Hanami::Action::Cache

    def initialize(directory:, document:, work_log:)
      @directory = directory
      @document = document
      @work_log = work_log
      super()
    end

    def handle(request, response)
      actor = request.env.fetch("HTTP_X_ACTOR", "anonymous")
      wants_detail = request.env["HTTP_X_REPRESENTATION"] == "detail"
      approved = @directory.approved?(actor)

      # A caller explicitly asking for the protected representation is denied
      # outright when access is not granted. No validator is set, so this can
      # never turn into a 304: the caller must re-request access.
      if wants_detail && !approved
        @work_log.record!(:denied, @document.version, actor)

        response.cache_control :private, :no_store
        response.headers[Hanami::Action::VARY] = VARY
        response.headers[Hanami::Action::CACHE_DIAGNOSTIC] = "access:re_request"

        halt 403, "Approval required for the detail representation"
      end

      representation = approved ? :detail : :summary
      body = approved ? @document.detail : @document.summary

      # The business actually ran. Record it before conditional handling so a
      # 304 can be distinguished from "the action was never invoked".
      @work_log.record!(representation, @document.version, actor)

      # The public summary is safe in a shared cache for a short time. The
      # detail representation is per-user and must not be stored by shared
      # caches. Setting these explicitly means the 304 keeps the same policy as
      # the 200 it replaces.
      if approved
        response.cache_control :private, :no_cache, max_age: 0
      else
        response.cache_control :public, max_age: 60
      end

      # An application may already depend on other request inputs. `fresh`
      # merges its own Vary values with these instead of replacing them.
      response.headers["Vary"] = "Accept-Encoding"

      # `variant` appends the permission decision to the resource version. A
      # tag for one representation can never validate the other, even though the
      # underlying document version is identical.
      response.fresh(
        etag: @document.version,
        variant: representation,
        vary: ["Authorization", "Cookie"]
      )

      response.body = body
    end
  end

  # A minimal read route. This is an ordinary Rack application: it accepts only
  # `GET /documents/:id`, dispatches to the action, and returns a normal Rack
  # triplet. Everything below goes through this route, not the action directly.
  # Every representation is encoded by the same negotiation layer.
  VARY = "Accept-Encoding, Authorization, Cookie"

  class ReadRoute
    def initialize(action, id: "7")
      @action = action
      @path = "/documents/#{id}"
    end

    def call(env)
      return not_found unless env[Rack::REQUEST_METHOD] == "GET"
      return not_found unless env[Rack::PATH_INFO] == @path

      @action.call(env)
    end

    private

    def not_found
      [404, {"content-type" => "text/plain", "content-length" => "9"}, ["Not Found"]]
    end
  end

  # Small helper around Rack::MockRequest that returns the status, headers and
  # body as plain values, and normalizes header lookup across Rack versions.
  module Client
    module_function

    def get(app, actor: nil, representation: nil, if_none_match: nil, if_modified_since: nil)
      options = {}
      options["HTTP_X_ACTOR"] = actor if actor
      options["HTTP_X_REPRESENTATION"] = representation if representation
      options["HTTP_IF_NONE_MATCH"] = if_none_match if if_none_match
      options["HTTP_IF_MODIFIED_SINCE"] = if_modified_since if if_modified_since

      response = Rack::MockRequest.new(app).get("/documents/7", options)

      {
        status: response.status,
        headers: response.headers,
        body: response.body,
        etag: response.headers["ETag"],
        cache_control: response.headers["Cache-Control"],
        vary: response.headers["Vary"],
        diagnostic: response.headers["X-Hanami-Cache"]
      }
    end
  end
end
