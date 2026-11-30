require 'find'
require 'monitor'

module Rack
  # Reloading application that unloads constants before reloading the relevant
  # files, calling the new rack app if it gets reloaded.
  class Unreloader
    # Mutex used to synchronize reloads
    MUTEX = Monitor.new

    # Reference to ::File as File may return Rack::File by default.
    File = ::File

    # Regexp for valid constant names, to prevent code execution.
    VALID_CONSTANT_NAME_REGEXP = /\A(?:::)?([A-Z]\w*(?:::[A-Z]\w*)*)\z/.freeze

    # Given the list of paths, find all matching files, or matching ruby files
    # in subdirecories if given a directory, and return an array of expanded
    # paths.
    def self.expand_directory_paths(paths)
      paths = expand_paths(paths)
      paths.map!{|f| File.directory?(f) ? ruby_files(f) : f}
      paths.flatten!
      paths
    end

    # Given the path glob or array of path globs, find all matching files
    # or directories, and return an array of expanded paths.
    def self.expand_paths(paths)
      paths = Array(paths).flatten
      paths.map!{|path| Dir.glob(path).sort_by!{|filename| filename.count('/')}}
      paths.flatten!
      paths.map!{|path| File.expand_path(path)}
      paths.uniq!
      paths
    end

    # The .rb files in the given directory or any subdirectory.
    def self.ruby_files(dir)
      files = []
      Find.find(dir) do |f|
        files << f if f =~ /\.rb\z/
      end
      files.sort
    end

    # Autoload the file for the given objects.  objs should be a string, symbol,
    # or array of them holding a Ruby constant name.  Access to the constant will
    # load the related file.  A non-nil logger will have output logged to it.
    def self.autoload_constants(objs, file, logger)
      strings = Array(objs).map(&:to_s)
      if strings.empty?
        # Remove file from $LOADED_FEATURES if there are no constants to autoload.
        # In general that is because the file is part of another class that will
        # handle loading the file separately, and if that class is reloaded, we
        # want to remove the loaded feature so the file can get loaded again.
        $LOADED_FEATURES.delete(file)
      else
        logger.info("Setting up autoload for #{file}: #{strings.join(' ')}") if logger
        strings.each do |s|
          obj, mod = split_autoload(s)

          if obj
            obj.autoload(mod, file)
          elsif logger
            logger.info("Invalid constant name: #{s}")
          end
        end
      end
    end

    # Split the given string into an array. The first is a module/class to add the
    # autoload to, and the second is the name of the constant to be autoloaded.
    def self.split_autoload(mod_string)
      if m = VALID_CONSTANT_NAME_REGEXP.match(mod_string)
        ns, sep, mod = m[1].rpartition('::')
        if sep.empty?
          [Object, mod]
        else
          [Object.module_eval("::#{ns}", __FILE__, __LINE__), mod]
        end
      end
    end

    # The Rack::Unreloader::Reloader instead related to this instance, if one.
    attr_reader :reloader

    # The Rack::Unreloader::TransactionalReloader related to this instance, if
    # the :transactional option was used.  nil otherwise.
    attr_reader :transactional_reloader

    # Setup the reloader. Options:
    # 
    # :autoload :: Whether to allow autoloading.  If not set to true, calls to
    #              autoload will eagerly require the related files instead of autoloading.
    # :cooldown :: The number of seconds to wait between checks for changed files.
    #              Defaults to 1.  Set to nil/false to not check for changed files.
    # :handle_reload_errors :: Whether reload to handle reload errors by returning
    #                          a 500 plain text response with the backtrace.
    # :reload :: Set to false to not setup a reloader, and just have require work
    #            directly.  Should be set to false in production mode.
    # :logger :: A Logger instance which will log information related to reloading.
    # :subclasses :: A string or array of strings of class names that should be unloaded.
    #                Any classes that are not subclasses of these classes will not be
    #                unloaded.  This also handles modules, but module names given must
    #                match exactly, since modules don't have superclasses.
    # :transactional :: Enable transactional reloading.  Candidates are loaded in
    #                   isolated namespaces and are only made active when adopted,
    #                   so failed or rejected candidates cannot affect the active
    #                   version.  May be true or an options hash that is merged
    #                   into the top-level options.  See
    #                   Unreloader::TransactionalReloader.
    # :entry :: The constant name in a transactional candidate that holds the Rack
    #           application.  Only used with :transactional.  Defaults to 'App'.
    # :entries :: An array of constant names when one candidate defines multiple
    #             Rack entries.  Each candidate must define all of them.  Only
    #             used with :transactional.
    # :approve :: A proc called with a prepared candidate during automatic
    #             transactional reloading.  If it returns false/nil, the candidate
    #             is rejected.  Only used with :transactional.
    def initialize(opts={}, &block)
      @app_block = block
      @autoload = opts[:autoload]
      @logger = opts[:logger]
      if opts.fetch(:reload, true) && opts[:transactional]
        require_relative('unreloader/transactional_reloader')
        transactional_opts = Hash === opts[:transactional] ? opts[:transactional] : {}
        opts = transactional_opts.merge(opts)
        opts.delete(:transactional)
        # A block that accepts the candidate is the application resolver; a
        # block without an argument cannot be called with the isolated
        # candidate, so the :entry option is used instead.
        app_block = block if block && block.arity != 0
        @reloader = @transactional_reloader = TransactionalReloader.new(opts.merge(:app_block=>app_block), self)
        @transactional_reloader
      elsif opts.fetch(:reload, true)
        @cooldown = opts.fetch(:cooldown, 1)
        @handle_reload_errors = opts[:handle_reload_errors]
        @last = Time.at(0)
        if @autoload
          require_relative('unreloader/autoload_reloader')
          @reloader = AutoloadReloader.new(opts)
        else
          require_relative('unreloader/reloader')
          @reloader = Reloader.new(opts)
        end
        reload!
      else
        @reloader = @cooldown = @handle_reload_errors = false
      end
    end

    # If the cooldown time has been passed, reload any application files that have changed.
    # Call the app with the environment.
    def call(env)
      if @transactional_reloader
        return @transactional_reloader.call(env)
      end

      if @cooldown && Time.now > @last + @cooldown
        begin
          MUTEX.synchronize{reload!}
        rescue StandardError, ScriptError => e
          raise unless @handle_reload_errors
          content = "#{e.class}: #{e}\n#{e.backtrace.join("\n")}"
          return [500, {'Content-Type' => 'text/plain', 'Content-Length' => content.bytesize.to_s}, [content]]
        end
        @last = Time.now
      end
      @app_block.call.call(env)
    end

    # Whether the unreloader is setup for reloading. If false, no reloading
    # is done after the initial require.
    def reload?
      !!@reloader
    end

    # Whether transactional reloading is enabled for this instance.
    def transactional?
      !!@transactional_reloader
    end
    alias transactional_reload? transactional?

    # Whether the unreloader is setup for autoloading. If false, autoloads
    # are treated as requires.
    def autoload?
      !!@autoload
    end

    # Add a file glob or array of file globs to monitor for changes.
    # Options:
    # :delete_hook :: When a file being monitored is deleted, call
    #                 this hook with the path of the deleted file.
    def require(paths, opts={}, &block)
      if @transactional_reloader
        @transactional_reloader.require_dependencies(paths, opts, &block)
      elsif @reloader
        @reloader.require_dependencies(paths, opts, &block)
      else
        Unreloader.expand_directory_paths(paths).each{|f| super(f)}
      end
    end

    # Add a file glob or array of file global to autoload and monitor
    # for changes. A block is required.  It will be called with the
    # path to be autoloaded, and should return the symbol for the
    # constant name to autoload. Accepts the same options as #require.
    def autoload(paths, opts={}, &block)
      raise ArgumentError, "block required" unless block

      if @autoload
        if @transactional_reloader
          transactional_autoload_dependencies(paths, opts, &block)
        elsif @reloader
          @reloader.autoload_dependencies(paths, opts, &block)
        else
          Unreloader.expand_directory_paths(paths).each{|f| Unreloader.autoload_constants(yield(f), f, @logger)}
        end
      else
        require(paths, opts, &block)
      end
    end

    # Records that each path in +files+ depends on +dependency+.  If there
    # is a modification to +dependency+, all related files will be reloaded
    # after +dependency+ is reloaded.  Both +dependency+ and each entry in +files+
    # can be an array of path globs.
    def record_dependency(dependency, *files)
      if @transactional_reloader
        # Dependency ordering does not apply to transactional candidates: every
        # candidate loads its complete source set, so a changed dependency is
        # picked up by the next prepared candidate automatically.
        @transactional_reloader.add_source_specs(files)
      elsif @reloader
        files = Unreloader.expand_paths(files)
        Unreloader.expand_paths(dependency).each do |path|
          @reloader.record_dependency(path, files)
        end
      end
    end

    # Record that a class is split into multiple files. +main_file+ should be
    # the main file for the class, which should require all of the other
    # files.  +files+ should be a list of all other files that make up the class.
    def record_split_class(main_file, *files)
      if @transactional_reloader
        # Split classes are naturally handled by loading every source file in
        # a candidate; there is nothing extra to record.
        nil
      elsif @reloader
        files = Unreloader.expand_paths(files)
        files.each do |file|
          record_dependency(file, main_file)
        end
        @reloader.skip_reload(files)
      end
    end

    # Reload the application, checking for changed files and reloading them.
    def reload!
      if @transactional_reloader
        @transactional_reloader.reload!
      elsif @reloader
        @reloader.reload!
      end
    end

    # Prepare a complete transactional candidate without switching to it.
    # Raises if the candidate cannot be loaded.  Does nothing and returns nil
    # if transactional reloading is not enabled.
    def prepare_candidate(paths=nil)
      @transactional_reloader.prepare(paths) if @transactional_reloader
    end
    alias prepare_candidate_version prepare_candidate

    # Adopt a transactional candidate prepared by #prepare_candidate, making it
    # the current version.  Requests already in progress finish on the prior
    # version.  Does nothing and returns nil if transactional reloading is not
    # enabled.
    def adopt_candidate(candidate)
      @transactional_reloader.adopt(candidate) if @transactional_reloader
    end
    alias switch_candidate adopt_candidate
    alias commit_candidate adopt_candidate

    # Reject a transactional candidate prepared by #prepare_candidate.  The
    # current version keeps serving.  Does nothing and returns nil if
    # transactional reloading is not enabled.
    def reject_candidate(candidate)
      @transactional_reloader.reject(candidate) if @transactional_reloader
    end

    # Prepare a transactional candidate and pass it to the approval proc (the
    # :approve option).  Adopts it and returns the candidate if approved, or
    # rejects it and returns nil.  Does nothing and returns nil if
    # transactional reloading is not enabled.
    def offer_candidate(paths=nil)
      @transactional_reloader.offer(paths) if @transactional_reloader
    end

    # Set the approval proc used for transactional candidates.
    def approve_candidate(&block)
      @transactional_reloader.approve = block if @transactional_reloader
    end

    # The version number of the active transactional candidate, or nil if
    # transactional reloading is not enabled.
    def version
      @transactional_reloader.version if @transactional_reloader
    end
    alias candidate_version version

    # The active transactional candidate, or nil if transactional reloading is
    # not enabled or no version is active.
    def current_candidate
      @transactional_reloader.current if @transactional_reloader
    end

    # A Rack endpoint for the application with the given constant name in the
    # active transactional candidate.  Multiple endpoints share the same
    # candidate version, so they switch together.  Returns nil if
    # transactional reloading is not enabled.
    def endpoint(name=nil)
      @transactional_reloader.endpoint(name) if @transactional_reloader
    end

    # The application with the given constant name in the active transactional
    # candidate, or nil if no version is active or transactional reloading is
    # not enabled.
    def app(name=nil)
      @transactional_reloader.app(name) if @transactional_reloader
    end

    # The number of requests currently being handled by the active
    # transactional candidate, or 0 if transactional reloading is not enabled.
    def active_request_count
      candidate = current_candidate
      candidate ? candidate.active_request_count : 0
    end

    # Prepare and adopt the first transactional version if none is active.
    # This is useful when all entry files must be registered before serving the
    # first request.  Does nothing and returns nil if transactional reloading
    # is not enabled.
    def start!
      @transactional_reloader.start! if @transactional_reloader
    end
    alias boot! start!

    # Records of unloaded transactional candidates, or an empty array if
    # transactional reloading is not enabled.
    def unloads
      @transactional_reloader ? @transactional_reloader.unloads : []
    end

    # The source file registrations for the active transactional candidate, or
    # an empty hash if transactional reloading is not enabled.
    def registrations
      @transactional_reloader ? @transactional_reloader.registrations : {}
    end

    # Whether the transactional candidate with the given version has been
    # unloaded.  Returns false if transactional reloading is not enabled.
    def unloaded?(version)
      @transactional_reloader ? @transactional_reloader.unloaded?(version) : false
    end

    # The unload records for a specific transactional candidate version.
    # Returns an empty array if transactional reloading is not enabled.
    def unloads_for(version)
      @transactional_reloader ? @transactional_reloader.unloads_for(version) : []
    end

    private

    # With transactional reloading, autoloads cannot be set up in an isolated
    # namespace before the file is loaded.  Instead, the files are added to the
    # source set and required into the candidate, which keeps the candidate
    # self-contained.  The block form is still accepted for compatibility.
    def transactional_autoload_dependencies(paths, opts={}, &block)
      @transactional_reloader.require_dependencies(paths, opts, &block)
    end
  end
end
