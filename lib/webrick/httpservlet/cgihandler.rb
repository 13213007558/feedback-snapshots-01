# frozen_string_literal: true
#
# cgihandler.rb -- CGIHandler Class
#
# Author: IPR -- Internet Programming with Ruby -- writers
# Copyright (c) 2001 TAKAHASHI Masayoshi, GOTOU Yuuzou
# Copyright (c) 2002 Internet Programming with Ruby writers. All rights
# reserved.
#
# $IPR: cgihandler.rb,v 1.27 2003/03/21 19:56:01 gotoyuzo Exp $

require 'rbconfig'
require 'tempfile'
require_relative '../config'
require_relative 'abstract'
require_relative 'cgi_env_declaration'

module WEBrick
  module HTTPServlet

    ##
    # Servlet for handling CGI scripts
    #
    # Example:
    #
    #  server.mount('/cgi/my_script', WEBrick::HTTPServlet::CGIHandler,
    #               '/path/to/my_script')
    #
    # A route may carry an optional CGIEnvDeclaration (or an Array of
    # allowed variable names) as its third mount argument.  The declaration
    # converges the environment derived from the request and server
    # configuration to the names that route's script is allowed to receive
    # before the environment crosses into the launched subprocess:
    #
    #  declaration = WEBrick::HTTPServlet::CGIEnvDeclaration.new(
    #    purpose: 'reporting', allow: %w[PATH LANG APP_ENV QUERY_STRING])
    #  server.mount('/cgi/report', WEBrick::HTTPServlet::CGIHandler,
    #               '/srv/scripts/echo_env.cgi', declaration)
    #
    # Without a declaration the handler keeps its traditional behaviour and
    # passes the full derived CGI environment to the script.

    class CGIHandler < AbstractServlet
      Ruby = RbConfig.ruby # :nodoc:
      CGIRunner = "\"#{Ruby}\" \"#{WEBrick::Config::LIBDIR}/httpservlet/cgi_runner.rb\"" # :nodoc:
      CGIRunnerArray = [Ruby, "#{WEBrick::Config::LIBDIR}/httpservlet/cgi_runner.rb".freeze].freeze # :nodoc:

      ##
      # Creates a new CGI script servlet for the script at +name+.
      #
      # +env_declaration+ is an optional CGIEnvDeclaration (or an Array of
      # variable names / a declaration Hash) restricting the environment the
      # launched script receives for this route.

      def initialize(server, name, env_declaration = nil)
        super(server, name)
        @script_filename = name
        @env_declaration = CGIEnvDeclaration.coerce(env_declaration)
        @tempdir = server[:TempDir]
        interpreter = server[:CGIInterpreter]
        if interpreter.is_a?(Array)
          @cgicmd = CGIRunnerArray + interpreter
        else
          @cgicmd = "#{CGIRunner} #{interpreter}"
        end
      end

      # :stopdoc:

      ##
      # Builds the environment hash that is marshaled to cgi_runner and
      # becomes the launched script's +ENV+.
      #
      # The candidate environment is derived from the request metavariables
      # (HTTPRequest#meta_vars) and the server configuration via
      # CGIEnv.derive.  When this route mounted an optional
      # CGIEnvDeclaration, the hash is converged to the names approved
      # for the route's purpose.  The request object itself is never
      # modified, so the original request remains available to the access
      # log and other callers.

      def build_cgi_meta(req)
        meta = CGIEnv.derive(req.meta_vars, @config, @script_filename)
        meta = @env_declaration.filter(meta) if @env_declaration
        meta
      end

      def do_GET(req, res)
        cgi_in = IO::popen(@cgicmd, "wb")
        cgi_out = Tempfile.new("webrick.cgiout.", @tempdir, mode: IO::BINARY)
        cgi_out.set_encoding("ASCII-8BIT")
        cgi_err = Tempfile.new("webrick.cgierr.", @tempdir, mode: IO::BINARY)
        cgi_err.set_encoding("ASCII-8BIT")
        begin
          cgi_in.sync = true
          meta = build_cgi_meta(req)
          dump = Marshal.dump(meta)

          cgi_in.write("%8d" % cgi_out.path.bytesize)
          cgi_in.write(cgi_out.path)
          cgi_in.write("%8d" % cgi_err.path.bytesize)
          cgi_in.write(cgi_err.path)
          cgi_in.write("%8d" % dump.bytesize)
          cgi_in.write(dump)

          req.body { |chunk| cgi_in.write(chunk) }
        ensure
          cgi_in.close
          status = $?.exitstatus
          sleep 0.1 if /mswin|bccwin|mingw/ =~ RUBY_PLATFORM
          data = cgi_out.read
          cgi_out.close(true)
          if errmsg = cgi_err.read
            if errmsg.bytesize > 0
              @logger.error("CGIHandler: #{@script_filename}:\n" + errmsg)
            end
          end
          cgi_err.close(true)
        end

        if status != 0
          @logger.error("CGIHandler: #{@script_filename} exit with #{status}")
        end

        data = "" unless data
        raw_header, body = data.split(/^[\xd\xa]+/, 2)
        raise HTTPStatus::InternalServerError,
          "Premature end of script headers: #{@script_filename}" if body.nil?

        begin
          header = HTTPUtils::parse_header(raw_header)
          if /^(\d+)/ =~ header['status'][0]
            res.status = $1.to_i
            header.delete('status')
          end
          if header.has_key?('location')
            # RFC 3875 6.2.3, 6.2.4
            res.status = 302 unless (300...400) === res.status
          end
          if header.has_key?('set-cookie')
            header['set-cookie'].each{|k|
              res.cookies << Cookie.parse_set_cookie(k)
            }
            header.delete('set-cookie')
          end
          header.each{|key, val| res[key] = val.join(", ") }
        rescue => ex
          raise HTTPStatus::InternalServerError, ex.message
        end
        res.body = body
      end
      alias do_POST do_GET

      # :startdoc:
    end

  end
end
