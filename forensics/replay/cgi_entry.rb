# frozen_string_literal: true

# CGI entrypoint for the offline replay.
#
# In datacenter A a CGI gateway (e.g. Apache mod_cgi/mod_cgid or an equivalent
# CGI runner) launches a Rack CGI script with the request facts in the process
# environment and the request body on stdin. This file is that script: the
# harness passes the upstream CGI environment as a JSON fixture path; the entry
# clears the inherited shell environment and imports exactly that fixture,
# then runs the REAL Rackup::Handler::CGI code path.

require 'json'
require_relative 'common'

replay_at = ENV['FORENSIC_REPLAY_AT']
fixture_path = ENV.fetch('FORENSIC_FIXTURE_PATH')
fixture = JSON.parse(File.binread(fixture_path))

ENV.clear
fixture.each { |key, value| ENV[key] = value.to_s }
ENV['FORENSIC_REPLAY_AT'] = replay_at if replay_at

ForensicsCommon.setup_load_path
require_relative '../app/forensic_app'

# cgi.rb calls Rackup::Handler.register at load time but does not require the
# registry itself; the rackup CLI loads rackup/handler first.
require 'rackup/handler'
require 'rackup/handler/cgi'

Rackup::Handler::CGI.run(ForensicApp)
