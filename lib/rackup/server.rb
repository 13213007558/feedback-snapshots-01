# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2022-2023, by Samuel Williams.

require 'optparse'
require 'fileutils'
require 'tmpdir'

require 'rack/builder'
require 'rack/common_logger'
require 'rack/content_length'
require 'rack/show_exceptions'
require 'rack/lint'
require 'rack/tempfile_reaper'

require 'rack/version'

require_relative 'version'
require_relative 'handler'

module Rackup
  class Server
    # Profiling artifacts are written in a directory which is only readable by
    # the user running the server, with each artifact likewise restricted.
    PROFILE_ARTIFACT_DIRECTORY_MODE = 0o700
    PROFILE_ARTIFACT_FILE_MODE = 0o600

    class Options
      def parse!(args)
        options = {}
        opt_parser = OptionParser.new("", 24, '  ') do |opts|
          opts.banner = "Usage: rackup [ruby options] [rack options] [rackup config]"

          opts.separator ""
          opts.separator "Ruby options:"

          lineno = 1
          opts.on("-e", "--eval LINE", "evaluate a LINE of code") { |line|
            eval line, TOPLEVEL_BINDING, "-e", lineno
            lineno += 1
          }

          opts.on("-d", "--debug", "set debugging flags (set $DEBUG to true)") {
            options[:debug] = true
          }
          opts.on("-w", "--warn", "turn warnings on for your script") {
            options[:warn] = true
          }
          opts.on("-q", "--quiet", "turn off logging") {
            options[:quiet] = true
          }

          opts.on("-I", "--include PATH",
                  "specify $LOAD_PATH (may be used more than once)") { |path|
            (options[:include] ||= []).concat(path.split(":"))
          }

          opts.on("-r", "--require LIBRARY",
                  "require the library, before executing your script") { |library|
            (options[:require] ||= []) << library
          }

          opts.separator ""
          opts.separator "Rack options:"
          opts.on("-b", "--builder BUILDER_LINE", "evaluate a BUILDER_LINE of code as a builder script") { |line|
            options[:builder] = line
          }

          opts.on("-s", "--server SERVER", "serve using SERVER (thin/puma/webrick)") { |s|
            options[:server] = s
          }

          opts.on("-o", "--host HOST", "listen on HOST (default: localhost)") { |host|
            options[:Host] = host
          }

          opts.on("-p", "--port PORT", "use PORT (default: 9292)") { |port|
            options[:Port] = port
          }

          opts.on("-O", "--option NAME[=VALUE]", "pass VALUE to the server as option NAME. If no VALUE, sets it to true. Run '#{$0} -s SERVER -h' to get a list of options for SERVER") { |name|
            name, value = name.split('=', 2)
            value = true if value.nil?
            options[name.to_sym] = value
          }

          opts.on("-E", "--env ENVIRONMENT", "use ENVIRONMENT for defaults (default: development)") { |e|
            options[:environment] = e
          }

          opts.on("-D", "--daemonize", "run daemonized in the background") { |d|
            options[:daemonize] ||= true
          }

          opts.on("--daemonize-noclose", "run daemonized in the background without closing stdout/stderr") {
            options[:daemonize] = :noclose
          }

          opts.on("-P", "--pid FILE", "file to store PID") { |f|
            options[:pid] = ::File.expand_path(f)
          }

          opts.separator ""
          opts.separator "Profiling options:"

          opts.on("--heap HEAPFILE", "Build the application, then dump the heap to HEAPFILE") do |e|
            options[:heapfile] = e
          end

          opts.on("--profile PROFILE", "Dump CPU or Memory profile to PROFILE (defaults to a private tempfile)") do |e|
            options[:profile_file] = e
          end

          opts.on("--profile-mode MODE", "Profile mode (cpu|wall|object)") do |e|
            unless %w[cpu wall object].include?(e)
              raise OptionParser::InvalidOption, "unknown profile mode: #{e}"
            end
            options[:profile_mode] = e.to_sym
          end

          opts.on("--profile-directory DIR", "Write profiling artifacts into DIR (created with private permissions)") do |directory|
            options[:profile_directory] = directory
          end

          opts.separator ""
          opts.separator "Common options:"

          opts.on_tail("-h", "-?", "--help", "Show this message") do
            puts opts
            puts handler_opts(options)

            exit
          end

          opts.on_tail("--version", "Show version") do
            puts "Rack #{Rack::RELEASE}"
            exit
          end
        end

        begin
          opt_parser.parse! args
        rescue OptionParser::InvalidOption => e
          warn e.message
          abort opt_parser.to_s
        end

        options[:config] = args.last if args.last && !args.last.empty?
        options
      end

      def handler_opts(options)
        info = []
        server = Rackup::Handler.get(options[:server]) || Rackup::Handler.default
        if server && server.respond_to?(:valid_options)
          info << ""
          info << "Server-specific options for #{server.name}:"

          has_options = false
          server.valid_options.each do |name, description|
            next if /^(Host|Port)[^a-zA-Z]/.match?(name.to_s) # ignore handler's host and port options, we do our own.
            info << sprintf("  -O %-21s %s", name, description)
            has_options = true
          end
          return "" if !has_options
        end
        info.join("\n")
      rescue NameError, LoadError
        return "Warning: Could not find handler specified (#{options[:server] || 'default'}) to determine handler-specific options"
      end
    end

    # Start a new rack server (like running rackup). This will parse ARGV and
    # provide standard ARGV rackup options, defaulting to load 'config.ru'.
    #
    # Providing an options hash will prevent ARGV parsing and will not include
    # any default options.
    #
    # This method can be used to very easily launch a CGI application, for
    # example:
    #
    #  Rackup::Server.start(
    #    :app => lambda do |e|
    #      [200, {'content-type' => 'text/html'}, ['hello world']]
    #    end,
    #    :server => 'cgi'
    #  )
    #
    # Further options available here are documented on Rackup::Server#initialize
    def self.start(options = nil)
      new(options).start
    end

    attr_writer :options

    # Options may include:
    # * :app
    #     a rack application to run (overrides :config and :builder)
    # * :builder
    #     a string to evaluate a Rack::Builder from
    # * :config
    #     a rackup configuration file path to load (.ru)
    # * :environment
    #     this selects the middleware that will be wrapped around
    #     your application. Default options available are:
    #       - development: CommonLogger, ShowExceptions, and Lint
    #       - deployment: CommonLogger
    #       - none: no extra middleware
    #     note: when the server is a cgi server, CommonLogger is not included.
    # * :server
    #     choose a specific Rackup::Handler, e.g. cgi, fcgi, webrick
    # * :daemonize
    #     if truthy, the server will daemonize itself (fork, detach, etc)
    #     if :noclose, the server will not close STDOUT/STDERR
    # * :pid
    #     path to write a pid file after daemonize
    # * :Host
    #     the host address to bind to (used by supporting Rackup::Handler)
    # * :Port
    #     the port to bind to (used by supporting Rackup::Handler)
    # * :AccessLog
    #     webrick access log options (or supporting Rackup::Handler)
    # * :debug
    #     turn on debug output ($DEBUG = true)
    # * :warn
    #     turn on warnings ($-w = true)
    # * :include
    #     add given paths to $LOAD_PATH
    # * :require
    #     require the given libraries
    #
    # Additional options for profiling app initialization include:
    # * :heapfile
    #     location for ObjectSpace.dump_all to write the output to
    # * :profile_file
    #     location for CPU/Memory (StackProf) profile output (defaults to a tempfile)
    # * :profile_mode
    #     StackProf profile mode (cpu|wall|object)
    # * :profile_directory
    #     directory for profiling artifacts, which is created (or tightened) so
    #     that only the current user can read it. Artifacts written without an
    #     absolute :profile_file/:heapfile path are placed here.
    def initialize(options = nil)
      @ignore_options = []

      if options
        @use_default_options = false
        @options = options
        @app = options[:app] if options[:app]
      else
        @use_default_options = true
        @options = parse_options(ARGV)
      end
    end

    def options
      merged_options = @use_default_options ? default_options.merge(@options) : @options
      merged_options.reject { |k, v| @ignore_options.include?(k) }
    end

    def default_options
      environment  = ENV['RACK_ENV'] || 'development'
      default_host = environment == 'development' ? 'localhost' : '0.0.0.0'

      {
        environment: environment,
        pid: nil,
        Port: 9292,
        Host: default_host,
        AccessLog: [],
        config: "config.ru"
      }
    end

    def app
      @app ||= options[:builder] ? build_app_from_string : build_app_and_options_from_config
    end

    class << self
      def logging_middleware
        lambda { |server|
          /CGI/.match?(server.server.name) || server.options[:quiet] ? nil : [Rack::CommonLogger, $stderr]
        }
      end

      def default_middleware_by_environment
        m = Hash.new {|h, k| h[k] = []}
        m["deployment"] = [
          [Rack::ContentLength],
          logging_middleware,
          [Rack::TempfileReaper]
        ]
        m["development"] = [
          [Rack::ContentLength],
          logging_middleware,
          [Rack::ShowExceptions],
          [Rack::Lint],
          [Rack::TempfileReaper]
        ]

        m
      end

      def middleware
        default_middleware_by_environment
      end
    end

    def middleware
      self.class.middleware
    end

    def start(&block)
      if options[:warn]
        $-w = true
      end

      if includes = options[:include]
        $LOAD_PATH.unshift(*includes)
      end

      Array(options[:require]).each do |library|
        require library
      end

      if options[:debug]
        $DEBUG = true
        require 'pp'
        p options[:server]
        pp wrapped_app
        pp app
      end

      check_pid! if options[:pid]

      # Touch the wrapped app, so that the config.ru is loaded before
      # daemonization (i.e. before chdir, etc).
      handle_profiling(options[:heapfile], options[:profile_mode], options[:profile_file], options[:profile_directory]) do
        wrapped_app
      end

      daemonize_app if options[:daemonize]

      write_pid if options[:pid]

      trap(:INT) do
        if server.respond_to?(:shutdown)
          server.shutdown
        else
          exit
        end
      end

      server.run(wrapped_app, **options, &block)
    end

    def server
      @_server ||= Handler.get(options[:server]) || Handler.default
    end

    private
      def build_app_and_options_from_config
        if !::File.exist? options[:config]
          abort "configuration #{options[:config]} not found"
        end

        return Rack::Builder.parse_file(self.options[:config])
      end

      def handle_profiling(heapfile, profile_mode, filename, directory)
        if heapfile || profile_mode
          with_artifact_cleanup do
            if heapfile
              require "objspace"
              ObjectSpace.trace_object_allocations_start
              yield
              GC.start

              @active_artifact_kind = "Heap diagnostic"
              artifact = write_artifact(directory, heapfile, "heap-#{artifact_timestamp}.dump") do |file|
                ObjectSpace.dump_all(output: file)
              end
              @active_artifact_kind = nil

              report_artifact("Heap diagnostic", artifact)
              exit
            end

            if profile_mode
              require "stackprof"

              @active_artifact_kind = "Profile diagnostic"
              artifact = write_artifact(directory, filename, "profile-#{artifact_timestamp}.dump") do |file|
                StackProf.run(mode: profile_mode, out: file) do
                  yield
                end
              end
              @active_artifact_kind = nil

              report_artifact("Profile diagnostic", artifact)
              exit
            end
          end
        else
          yield
        end
      end

      # Profiling artifacts are written as temporary files first, then renamed
      # into place. Only the final artifact is left behind after a successful
      # run; an interrupted run removes its temporary file and reports no
      # finished artifact.
      def write_artifact(directory, filename, default_filename)
        path = artifact_path(directory, filename, default_filename)
        temporary = "#{path}.#{Process.pid}.#{format('%06x', rand(1 << 24))}.tmp"

        register_temporary_artifact(temporary)
        begin
          ::File.open(temporary, ::File::WRONLY | ::File::CREAT | ::File::EXCL, PROFILE_ARTIFACT_FILE_MODE) do |file|
            yield file
          end
          ::File.chmod(PROFILE_ARTIFACT_FILE_MODE, temporary)
          ::File.rename(temporary, path)
          path
        ensure
          if ::File.exist?(temporary)
            ::File.delete(temporary)
          end
          unregister_temporary_artifact(temporary)
        end
      end

      def artifact_path(directory, filename, default_filename)
        if directory
          root = prepare_artifact_directory(directory)
        elsif filename && ::File.expand_path(filename) == filename
          # Backwards compatibility: an explicit absolute path is used as-is,
          # but the artifact itself is still restricted to the current user.
          return ::File.expand_path(filename)
        else
          root = prepare_artifact_directory(nil)

          if filename
            return ::File.join(root, filename)
          end
        end

        if filename && ::File.expand_path(filename) == filename
          path = ::File.expand_path(filename)
        elsif filename
          path = ::File.join(root, filename)
        else
          path = ::File.join(root, default_filename)
        end

        if directory && !artifact_within?(path, root)
          raise ArgumentError, "profiling artifact must be written inside the configured profile directory: #{path}"
        end

        path
      end

      def artifact_within?(path, directory)
        path == directory || path.start_with?(directory + ::File::SEPARATOR)
      end

      def prepare_artifact_directory(directory)
        if directory
          directory = ::File.expand_path(directory)

          begin
            stat = ::File.lstat(directory)
          rescue Errno::ENOENT
            ::FileUtils.mkdir_p(directory)
          else
            raise ArgumentError, "profile directory is a symbolic link: #{directory}" if stat.symlink?
            raise ArgumentError, "profile directory is not a directory: #{directory}" unless stat.directory?
          end

          ::File.chmod(PROFILE_ARTIFACT_DIRECTORY_MODE, directory)
          directory
        else
          directory = ::Dir.mktmpdir("rackup-profile-")
          ::File.chmod(PROFILE_ARTIFACT_DIRECTORY_MODE, directory)
          directory
        end
      end

      def artifact_timestamp
        Time.now.utc.strftime("%Y%m%d-%H%M%S")
      end

      def report_artifact(kind, path)
        available = ::File.file?(path) && ::File.size(path) > 0
        puts "#{kind} artifact: #{available ? 'available' : 'unavailable'}"
        available
      end

      def register_temporary_artifact(path)
        (@temporary_artifacts ||= []) << path
      end

      def unregister_temporary_artifact(path)
        @temporary_artifacts&.delete(path)
      end

      def cleanup_temporary_artifacts
        Array(@temporary_artifacts).each do |path|
          begin
            ::File.delete(path) if ::File.exist?(path)
          rescue SystemCallError
            # Best effort: the temporary artifact is already private, so leaving
            # it behind still keeps the artifact directory private.
          end
        end
        @temporary_artifacts&.clear
      end

      def with_artifact_cleanup
        handlers = {}

        [:INT, :TERM, :HUP].each do |signal|
          begin
            handlers[signal] = Signal.trap(signal) do
              cleanup_temporary_artifacts
              if kind = @active_artifact_kind
                puts "#{kind} artifact: unavailable"
              end
              exit(128 + Signal.list.fetch(signal.to_s))
            end
          rescue ArgumentError
            # Signal is not supported on this platform.
          end
        end

        begin
          yield
        ensure
          @active_artifact_kind = nil
          cleanup_temporary_artifacts
          handlers.each do |signal, handler|
            begin
              Signal.trap(signal, handler || "DEFAULT")
            rescue ArgumentError
              # Signal is not supported on this platform.
            end
          end
        end
      end

      def build_app_from_string
        Rack::Builder.new_from_string(self.options[:builder])
      end

      def parse_options(args)
        # Don't evaluate CGI ISINDEX parameters.
        args.clear if ENV.include?(Rack::REQUEST_METHOD)

        @options = opt_parser.parse!(args)
        @options[:config] = ::File.expand_path(options[:config])
        ENV["RACK_ENV"] = options[:environment]
        @options
      end

      def opt_parser
        Options.new
      end

      def build_app(app)
        middleware[options[:environment]].reverse_each do |middleware|
          middleware = middleware.call(self) if middleware.respond_to?(:call)
          next unless middleware
          klass, *args = middleware
          app = klass.new(app, *args)
        end
        app
      end

      def wrapped_app
        @wrapped_app ||= build_app app
      end

      def daemonize_app
        # Cannot be covered as it forks
        # :nocov:
        Process.daemon(true, options[:daemonize] == :noclose)
        # :nocov:
      end

      def write_pid
        ::File.open(options[:pid], ::File::CREAT | ::File::EXCL | ::File::WRONLY ){ |f| f.write("#{Process.pid}") }
        at_exit { ::FileUtils.rm_f(options[:pid]) }
      rescue Errno::EEXIST
        check_pid!
        retry
      end

      def check_pid!
        return unless ::File.exist?(options[:pid])

        pid = ::File.read(options[:pid]).to_i
        raise Errno::ESRCH if pid == 0

        Process.kill(0, pid)
        exit_with_pid(pid)
      rescue Errno::ESRCH
        ::File.delete(options[:pid])
      rescue Errno::EPERM
        exit_with_pid(pid)
      end

      def exit_with_pid(pid)
        $stderr.puts "A server is already running (pid: #{pid}, file: #{options[:pid]})."
        exit(1)
      end
  end

end
