# frozen_string_literal: true
#
# cgi_env_declaration.rb -- Per-route CGI environment declarations
#
# A CGI route derives its candidate environment from the request
# (HTTPRequest#meta_vars) and from the server configuration
# (WEBrick::Config::HTTP, for example :CGIPathEnv and :CGIEnv).  The
# environment is then marshaled to cgi_runner.rb, which replaces the
# launcher process environment and execs the launched script, so the
# hash handed to the runner is exactly the set of variables the child
# process can observe.
#
# CGIEnvDeclaration is the optional per-route statement of which of those
# variables a script is allowed to receive for the route's purpose.  When
# no declaration is mounted, CGIHandler keeps its historical behaviour and
# passes the whole derived environment through.

module WEBrick
  module HTTPServlet

    ##
    # Builds the candidate CGI environment at the CGIHandler launch
    # boundary from request metavariables and server configuration.
    #
    # This is the single derivation point used by CGIHandler; it never
    # mutates the HTTPRequest or the hash returned by HTTPRequest#meta_vars
    # in place, so the original request stays available to logging and to
    # other consumers.

    module CGIEnv
      module_function

      ##
      # Returns a fresh environment hash for the script at
      # +script_filename+.  +meta+ is the hash produced by
      # HTTPRequest#meta_vars.  +server_config+ is the servlet's server
      # configuration and may contribute:
      #
      # * +:CGIPathEnv+ - the +PATH+ value handed to the CGI child
      #   (historical CGIHandler behaviour);
      # * +:CGIEnv+ - a hash of extra environment variables derived from
      #   the service configuration (values are stringified; +nil+ values
      #   are skipped, matching cgi_runner's +ENV[k] = v if v+).

      def derive(meta, server_config, script_filename)
        env = meta.dup
        env["SCRIPT_FILENAME"] = script_filename
        env["PATH"] = server_config[:CGIPathEnv]
        env.delete("HTTP_PROXY")
        if /mswin|bccwin|mingw/ =~ RUBY_PLATFORM
          env["SystemRoot"] = ENV["SystemRoot"]
        end
        if (configured = server_config[:CGIEnv])
          configured.each do |key, value|
            next if value.nil?
            env[key.to_s] = value.to_s
          end
        end
        env
      end
    end

    ##
    # Optional declaration attached to a CGI route describing the
    # environment variable names its launched script is allowed to
    # receive.
    #
    #   declaration = WEBrick::HTTPServlet::CGIEnvDeclaration.new(
    #     purpose: "ops-diagnostics",
    #     allow: %w[PATH LANG HOME USER APP_ENV REQUEST_METHOD QUERY_STRING
    #               HTTP_X_REQUEST_ID]
    #   )
    #   server.mount("/cgi/ops", WEBrick::HTTPServlet::CGIHandler,
    #                "/srv/scripts/ops_echo.cgi", declaration)
    #
    # The declaration is enforced at the launch boundary: CGIHandler filters
    # the derived environment through #filter before marshalling it to the
    # CGI runner, so the actual child process only sees permitted names.
    # #reconcile compares the names an actually launched script reported
    # back (for example from an echo CGI) against the declaration, closing
    # the loop at the real subprocess boundary.

    class CGIEnvDeclaration

      ##
      # Keys the CGI launch chain itself requires regardless of the route
      # declaration.  cgi_runner.rb reads SCRIPT_FILENAME to exec the
      # script, so it is always retained.

      LAUNCH_KEYS = %w[SCRIPT_FILENAME].freeze

      ##
      # The route purpose this declaration was written for, used in logs
      # and reconciliation reports.

      attr_reader :purpose

      ##
      # The approved variable names, or +nil+ when no allowlist was given
      # (the declaration then permits the whole derived environment, which
      # is also the behaviour when no declaration is mounted).

      attr_reader :allow

      ##
      # Creates a declaration.
      #
      # +purpose+ labels the route's use.  +allow+ is the optional list of
      # environment variable names the script may receive; when omitted or
      # +nil+ every derived variable is passed through.

      def initialize(purpose: nil, allow: nil)
        @purpose = purpose.to_s unless purpose.nil?
        @allow = normalize_allowlist(allow)
      end

      ##
      # Coerces a mount option into a CGIEnvDeclaration:
      #
      # * +nil+ - no declaration;
      # * a CGIEnvDeclaration - returned as-is;
      # * an Array of names - a declaration with that allowlist;
      # * a Hash - keyword arguments for #initialize
      #   (<code>{ purpose: "ops", allow: %w[PATH] }</code>).

      def self.coerce(value)
        case value
        when nil
          nil
        when CGIEnvDeclaration
          value
        when Hash
          new(**value.transform_keys { |key| key.to_sym })
        when Array
          new(allow: value)
        else
          raise ArgumentError,
                "CGI environment declaration must be a CGIEnvDeclaration, " \
                "an Array of names or a Hash, got #{value.class}"
        end
      end

      ##
      # Whether this declaration enumerates an explicit allowlist.

      def declared?
        !@allow.nil?
      end

      ##
      # Whether +name+ is permitted by this declaration.  Without an
      # allowlist every name is permitted.

      def allows?(name)
        return true unless declared?
        @allow.include?(name.to_s)
      end

      ##
      # Returns a copy of +env+ containing only the names permitted by this
      # declaration plus the launch plumbing keys.  When no allowlist is
      # declared the environment is returned unchanged (as a fresh hash).

      def filter(env)
        return env.dup unless declared?
        env.each_with_object({}) do |(key, value), filtered|
          name = key.to_s
          if LAUNCH_KEYS.include?(name) || @allow.include?(name)
            filtered[name] = value
          end
        end
      end

      ##
      # Reconciles the environment names actually observed inside the
      # launched script (+received_names+, typically parsed from an echo
      # CGI response) with this declaration.
      #
      # Returns a report Hash with:
      #
      # * +:purpose+ - the declared purpose;
      # * +:declared+ - the sorted approved names (or the received set when
      #   the declaration has no allowlist);
      # * +:received+ - the sorted observed names;
      # * +:allowed_but_missing+ - approved names the child did not receive;
      # * +:denied_but_received+ - observed names outside the declaration
      #   and launch plumbing (the convergence violation);
      # * +:converged+ - true when nothing denied reached the child.

      def reconcile(received_names)
        received = Array(received_names).map(&:to_s).uniq.sort
        if declared?
          permitted = (@allow + LAUNCH_KEYS).uniq.sort
          {
            purpose: @purpose,
            declared: @allow.sort,
            received: received,
            allowed_but_missing: @allow.sort - received,
            denied_but_received: received - permitted,
            converged: (received - permitted).empty?,
          }
        else
          {
            purpose: @purpose,
            declared: received,
            received: received,
            allowed_but_missing: [],
            denied_but_received: [],
            converged: true,
          }
        end
      end

      ##
      # A compact representation suitable for logging or configuration
      # snapshots.

      def to_h
        hash = {}
        hash[:purpose] = @purpose if @purpose
        hash[:allow] = @allow if @allow
        hash
      end

      private

      def normalize_allowlist(allow)
        return nil if allow.nil?
        names = Array(allow).map { |name| name.to_s }
        if names.empty? || names.any?(&:empty?)
          raise ArgumentError, "CGI environment allowlist must list non-empty variable names"
        end
        names.uniq
      end
    end

  end
end
