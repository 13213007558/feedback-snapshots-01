#!/usr/bin/env ruby
# frozen_string_literal: true
#
# The single local acceptance CGI script shared by both routes of the
# CGI environment convergence scenario.
#
# It echoes the environment the *actually launched subprocess* received:
# the full sorted ENV key set plus the values of a few ordinary variable
# names spanning service configuration and request-derived CGI metavars.
# The route's declaration decides which of these names survive the
# CGIHandler -> cgi_runner -> exec boundary.

repo_lib = File.expand_path("../../lib", __dir__)
$LOAD_PATH.unshift(repo_lib) if File.directory?(repo_lib)

require "json"
require "webrick/cgi"

WATCHED_NAMES = %w[
  PATH LANG LC_ALL TZ TERM HOME USER LOGNAME
  APP_ENV SERVICE_NAME
  REQUEST_METHOD QUERY_STRING HTTP_X_REQUEST_ID HTTP_X_ROLE
].freeze

class EchoEnvCGI < WEBrick::CGI
  def do_GET(_req, res)
    res["Content-Type"] = "application/json; charset=utf-8"
    res.status = 200

    variables = {}
    WATCHED_NAMES.each do |name|
      variables[name] = ENV[name]
    end

    report = {
      "script" => File.expand_path(__FILE__),
      "pid" => Process.pid,
      "ruby" => RUBY_VERSION,
      "route_script_name" => ENV["SCRIPT_NAME"],
      "route_path_info" => ENV["PATH_INFO"],
      "env_names" => ENV.keys.sort,
      "variables" => variables,
    }
    res.body = JSON.pretty_generate(report)
  end

  alias do_POST do_GET
end

EchoEnvCGI.new.start
