require 'monitor'

module Rack
  class Unreloader
    # Optional reloader used when the :transactional option is given to
    # Rack::Unreloader.new.  It prepares complete candidate versions in
    # isolated namespaces and only makes a candidate active when it is
    # explicitly adopted.  The default reloader, and the loading interface for
    # services that do not enable this mode, are unchanged.
    class TransactionalReloader
      File = ::File

      # Thread local holding the candidate that is currently loading files or
      # handling a request, so nested Unreloader#require calls are routed to
      # that candidate instead of the active version.
      THREAD_CANDIDATE = :rack_unreloader_transactional_candidate

      # Raised when a candidate has no application object to serve requests.
      # This is used internally to defer the initial version until all of the
      # entry files have been registered.
      class ApplicationNotFound < StandardError; end

      # A record of a version being unloaded.  +files+ contains the source
      # files that were registered for the version and +constants+ contains
      # the constants that existed in the version's isolated namespace.
      Unload = Struct.new(:version, :reason, :files, :constants) do
        def initialize(version, reason, files, constants)
          super(version, reason, files.dup.freeze, constants.dup.freeze)
          freeze
        end

        def to_h
          {:version => version, :reason => reason, :files => files, :constants => constants}
        end
      end

      # Methods installed on a candidate's namespace and on classes/modules
      # defined by the candidate.  They load local files into the candidate's
      # namespace, so requiring a helper from a candidate can never change the
      # constants of the version that is currently serving requests.
      module LoaderMethods
        def require(feature)
          __unreloader_candidate__.require_feature(feature, __unreloader_file__)
        end

        def require_relative(feature)
          __unreloader_candidate__.require_relative_feature(feature, __unreloader_file__)
        end

        def load(feature, wrap=false)
          __unreloader_candidate__.load_feature(feature, __unreloader_file__, wrap)
        end

        # Called by Ruby whenever a constant is added to the namespace or to a
        # class/module defined by the candidate.  Installing the loader methods
        # here means a require_relative call in a class body is still routed to
        # the candidate, even though the class does not exist in the namespace
        # yet when the class body starts executing.
        def const_added(name)
          begin
            value = const_get(name, false)
            if value.is_a?(Module) && __unreloader_owned_module__(value)
              value.extend(LoaderMethods) unless value.singleton_class.ancestors.include?(LoaderMethods)
              if value.is_a?(Class) && !value.ancestors.include?(LoaderMethods)
                value.include(LoaderMethods)
              end
              value.instance_variable_set(:@__unreloader_candidate, __unreloader_candidate__)
              value.instance_variable_set(:@__unreloader_file, __unreloader_file__)
            end
          rescue NameError
            nil
          end
          super
        end

        # Whether the module was defined inside the candidate's namespace (as
        # opposed to being an external class or module assigned to a constant).
        # External modules are not extended, since that would make the same
        # module behave differently in different candidates.
        def __unreloader_owned_module__(value)
          name = value.name
          return true if name.nil?
          name.start_with?("#{inspect}::")
        end

        private

        def __unreloader_file__
          @__unreloader_file || (
            (self.class if respond_to?(:class)).instance_variable_get(:@__unreloader_file) rescue nil
          )
        end

        # The candidate is stored on the namespace and on each class/module
        # defined by the candidate, so it remains available when a class method
        # calls require_relative at request time.  As a final fallback, use the
        # candidate handling this thread (for example a module included by a
        # candidate and extended later).
        def __unreloader_candidate__
          @__unreloader_candidate || (
            (self.class if respond_to?(:class)).instance_variable_get(:@__unreloader_candidate) rescue nil
          ) || TransactionalReloader.current_candidate ||
            raise(NameError, 'transactional reloader candidate is not available')
        end
      end

      # A candidate version.  All constants defined by its files live in the
      # candidate's anonymous namespace, and are not visible to Object or to
      # any other candidate.
      class Candidate
        attr_reader :version, :namespace, :app, :state

        def initialize(reloader, version)
          @reloader = reloader
          @version = version
          @namespace = Module.new
          @namespace.extend(LoaderMethods)
          @namespace.instance_variable_set(:@__unreloader_candidate, self)
          @namespace.instance_variable_set(:@__unreloader_file, nil)
          @app = nil
          @state = :prepared
          @registrations = {}
          @loaded = {}
          @loading = []
          @constant_names = []
          @entry_directory = nil
          @active_requests = 0
          @failure = nil
          @mutex = Mutex.new
          # Serializes loading, including nested require_relative calls made by
          # files being evaluated.  A Monitor is used because loading is
          # reentrant.
          @load_lock = Monitor.new
        end

        # Whether the candidate is prepared but not active, rejected, or
        # unloaded.  Only a candidate in this state can be adopted.
        def prepared?
          @state == :prepared
        end

        # Whether the candidate is the current version.
        def active?
          @state == :active
        end

        # Whether the candidate has been unloaded.  Failed, rejected, and
        # superseded versions are unloaded.
        def unloaded?
          @state == :unloaded
        end

        # Whether the candidate can still serve requests and expose
        # registrations.  This is true only for the active version.
        def usable?
          active?
        end

        # The exception that caused loading this candidate to fail, if any.
        attr_reader :failure

        # Return a constant from this candidate's namespace.  This is useful
        # when an entry file defines more than one Rack application.
        def app_for(name)
          app = @namespace.const_get(name.to_s)
          raise ArgumentError, "constant #{name} in candidate version #{version} does not respond to call" unless app.respond_to?(:call)
          app
        end

        # A snapshot of the files registered for this candidate, keyed by
        # absolute path.  The values contain the modification time used when
        # the file was loaded and the constants that file introduced.
        def registrations
          @mutex.synchronize do
            @registrations.each_with_object({}) do |(file, entry), hash|
              hash[file] = {:mtime => entry[:mtime], :constants => entry[:constants].dup.freeze}
            end
          end
        end

        # The files registered for this candidate, sorted for stable output.
        def registered_files
          @mutex.synchronize{@registrations.keys.sort}
        end

        # The constant paths defined in this candidate's namespace.
        def constant_names
          @mutex.synchronize{@constant_names.dup}
        end

        # The number of requests currently being handled by this candidate.
        def active_request_count
          @mutex.synchronize{@active_requests}
        end

        # Load all files matching the given paths into this candidate.
        def load_sources(paths)
          Unreloader.expand_directory_paths(paths).each{|file| load_path(file)}
          nil
        end

        # Load one absolute file into this candidate's namespace.  Files are
        # loaded at most once per candidate unless +force+ is true (used by
        # Kernel#load semantics).  All top level constants defined by the file
        # become constants in the candidate namespace.
        def load_path(path, force=false)
          path = File.expand_path(path)
          @load_lock.synchronize do
            @mutex.synchronize do
              return false if !force && @loaded[path]
              raise LoadError, "cannot load such file -- #{path}" unless File.file?(path)
              @loaded[path] = true
            end

            before = constant_snapshot
            mtime = File.mtime(path)
            @mutex.synchronize do
              @loading << path
              @namespace.instance_variable_set(:@__unreloader_file, path)
            end

            @reloader.log("Loading #{path} (candidate #{version})")
            begin
              @namespace.module_eval(File.read(path), path, 1)
            rescue Exception
              @constant_names = constant_snapshot.keys
              register(path, mtime, before)
              @reloader.log("Failed to load #{path} (candidate #{version})")
              raise
            ensure
              @mutex.synchronize do
                @loading.pop
                @namespace.instance_variable_set(:@__unreloader_file, @loading.last)
              end
            end
            after = constant_snapshot
            @constant_names = after.keys
            register(path, mtime, before)
            added = after.keys - before.keys
            @reloader.log("New constants in #{path}: #{added.join(' ')}") unless added.empty?
            install_loaders(after, added, path)
            true
          end
        end

        # Resolve a require feature.  Local files are loaded into the
        # candidate namespace, while other features (usually gems) are loaded
        # normally.
        def require_feature(feature, from_file=nil)
          if path = resolve_local(feature, from_file)
            load_path(path)
          else
            Kernel.require(feature)
          end
        end

        # Resolve a require_relative feature relative to the file currently
        # being loaded, or the file that defined the calling class.
        def require_relative_feature(feature, from_file=nil)
          path = File.expand_path(feature.to_s, from_file ? File.dirname(from_file) : entry_directory)
          path = "#{path}.rb" if !File.extname(path).eql?('.rb') && !File.file?(path)
          load_path(path)
        end

        # Resolve a load feature.
        def load_feature(feature, from_file=nil, wrap=false)
          feature = feature.to_s
          base = from_file ? File.dirname(from_file) : entry_directory
          if !feature.start_with?('/') && (feature.start_with?('.') || File.file?(File.expand_path(feature, base)))
            path = File.expand_path(feature, base)
            path = "#{path}.rb" if !File.extname(path).eql?('.rb') && !File.file?(path)
            load_path(path, true)
          elsif path = resolve_local(feature, from_file)
            load_path(path, true)
          else
            Kernel.load(feature, wrap)
          end
        end

        # Resolve the application object for this candidate.  The block given
        # to Rack::Unreloader.new may accept the candidate and return the
        # application; otherwise the configured entry constant is looked up in
        # the candidate namespace.  A NameError raised by a zero-arity block
        # (the common <tt>{App}</tt> form) falls back to the entry constant.
        def resolve_app(entry_constant, app_block, entries=nil)
          app = nil
          if app_block && app_block.arity != 0
            # A block accepting an argument is called with the candidate, which
            # is the recommended form for transactional reloading:
            #   Rack::Unreloader.new(transactional: true){|candidate| candidate.app_for(:App)}
            app = app_block.call(self)
          end
          if app.nil? && entry_constant
            begin
              app = @namespace.const_get(entry_constant.to_s)
            rescue NameError
              raise ApplicationNotFound, "candidate version #{version} did not define #{entry_constant}"
            end
          end
          raise ApplicationNotFound, "candidate version #{version} did not define an application" unless app
          raise ArgumentError, "candidate version #{version} application does not respond to call" unless app.respond_to?(:call)

          # Verify every named entry exists and is callable.  A candidate that
          # is missing one entry must not be exposed as a complete version.
          Array(entries).each do |name|
            begin
              value = name.to_s == entry_constant.to_s ? app : @namespace.const_get(name.to_s)
            rescue NameError
              raise ApplicationNotFound, "candidate version #{version} did not define #{name}"
            end
            unless value.respond_to?(:call)
              raise ArgumentError, "candidate version #{version} constant #{name} does not respond to call"
            end
          end

          @mutex.synchronize{@app = app}
          self
        end

        # Remove this candidate's constants and registrations.  Called for
        # failed, rejected, and superseded versions.  Attempting to unload an
        # already unloaded candidate is a no-op.
        def unload!(reason, record=true)
          files = constants = nil
          @mutex.synchronize do
            return nil if @state == :unloaded
            @state = :unloaded
            files = @registrations.keys
            constants = @constant_names
            @registrations = {}
            @loaded.clear
            @loading.clear
            @constant_names = []
            @app = nil
          end
          @reloader.record_unload(self, reason, files, constants) if record
          # Drop reference cycles from loader methods installed on the
          # candidate's classes back to this candidate before removing the
          # namespace constants.
          detach_loaders
          @namespace.constants(false).each do |const|
            begin
              @namespace.send(:remove_const, const)
            rescue NameError
              nil
            end
          end
          files.each{|file| @reloader.log("Unloaded file #{file} (candidate #{version})")}
          nil
        end

        # Adopt this candidate, making it the current version.  Returns the
        # candidate.  No-op if it is already active; raises if the candidate
        # was already unloaded or rejected.
        def adopt!
          @reloader.adopt(self)
        end

        # Reject this prepared candidate.  The current version keeps serving.
        # Raises if the candidate is the active version or no longer prepared.
        def reject!
          @reloader.reject(self)
        end

        # Mark this candidate as the current version.  Called by the reloader.
        def mark_active!
          @state = :active
        end

        # Mark this candidate as superseded by a newer version.  It remains
        # available to requests that are already being handled.
        def mark_retired!
          @state = :retired
        end

        # Mark this candidate as failed.  Failed candidates are unloaded
        # before the load error is re-raised.
        def mark_failed!(exception)
          @failure = exception
          @state = :failed
        end

        # The directory of the candidate's first source file, used as the base
        # for require_relative calls made outside a file context.
        def entry_directory
          @entry_directory ||= (@registrations.keys.first && File.dirname(@registrations.keys.first)) || Dir.pwd
        end

        def entry_directory=(directory)
          @entry_directory = directory
        end

        # Increment the active request count.  Called before calling the app.
        def add_active_request
          @mutex.synchronize{@active_requests += 1}
        end

        # Decrement the active request count.  Returns true if the candidate
        # was retired and this was the last active request.
        def remove_active_request
          @mutex.synchronize do
            @active_requests -= 1 if @active_requests > 0
            @active_requests <= 0 && @state == :retired
          end
        end

        private

        def register(path, mtime, before)
          after = constant_snapshot
          constants = (after.keys - before.keys).freeze
          @mutex.synchronize do
            @registrations[path] = {:mtime => mtime, :constants => constants}
          end
        end

        # A snapshot of all constants in the candidate namespace, including
        # nested constants.  Paths use :: separators.
        def constant_snapshot
          result = {}
          seen = {}
          walk_constants(@namespace, nil, result, seen)
          result
        end

        def walk_constants(mod, prefix, result, seen)
          return if seen[mod.object_id]
          seen[mod.object_id] = true
          mod.constants(false).each do |name|
            path = prefix ? "#{prefix}::#{name}" : name.to_s
            result[path] = true
            begin
              value = mod.const_get(name, false)
            rescue Exception
              next
            end
            walk_constants(value, path, result, seen) if value.is_a?(Module)
          end
        end

        # Install loader methods on classes/modules defined by the file.
        def install_loaders(after, added, file)
          added.each do |path|
            value = @namespace
            path.split('::').each do |part|
              value = value.const_get(part.to_sym, false)
            end
            install_loader(value, file)
          rescue NameError
            nil
          end
        end

        # Install loader methods on a class/module defined by the candidate.
        # The file recorded for the object is the file whose value expression
        # created it, which is the file that a request-time require_relative
        # should resolve relative to.
        def install_loader(value, file)
          return unless value.is_a?(Module)
          return unless owned_module?(value)
          value.extend(LoaderMethods) unless value.singleton_class.ancestors.include?(LoaderMethods)
          if value.is_a?(Class) && !value.ancestors.include?(LoaderMethods)
            # Also support require_relative calls made from instance methods.
            value.include(LoaderMethods)
          end
          value.instance_variable_set(:@__unreloader_candidate, self)
          value.instance_variable_set(:@__unreloader_file, file)
          value.constants(false).each do |name|
            begin
              child = value.const_get(name, false)
            rescue Exception
              next
            end
            install_loader(child, file) if child.is_a?(Module) && !child.equal?(value)
          end
        rescue TypeError, FrozenError
          nil
        end

        # Remove candidate references from classes/modules defined by this
        # candidate.  The constants themselves become unreachable when removed
        # from the namespace, so this mainly releases singleton caches.
        def detach_loaders
          seen = {}
          detach = lambda do |mod|
            return if seen[mod.object_id]
            seen[mod.object_id] = true
            if mod.instance_variable_get(:@__unreloader_candidate).equal?(self)
              mod.remove_instance_variable(:@__unreloader_candidate) rescue nil
              mod.remove_instance_variable(:@__unreloader_file) rescue nil
            end
            mod.constants(false).each do |name|
              begin
                child = mod.const_get(name, false)
              rescue Exception
                next
              end
              detach.call(child) if child.is_a?(Module) && owned_module?(child)
            end
          end
          detach.call(@namespace)
        rescue Exception
          nil
        end

        # Whether the module was defined inside the candidate's namespace.
        def owned_module?(value)
          name = value.name
          return true if name.nil?
          name.start_with?("#{@namespace.inspect}::")
        end

        # Find a local file for a require feature.  Only files that are part
        # of this reloader's source set (or files next to the requiring file)
        # are considered local; everything else is delegated to Kernel.require
        # so gems are never loaded into the candidate namespace.
        def resolve_local(feature, from_file)
          feature = feature.to_s
          base = from_file ? File.dirname(from_file) : entry_directory
          if feature.start_with?('/')
            candidates = [feature, "#{feature}.rb"]
          elsif feature.start_with?('.')
            path = File.expand_path(feature, base)
            candidates = [path, "#{path}.rb"]
          else
            path = File.expand_path(feature, base)
            candidates = [path, "#{path}.rb"]
            candidates.concat(@reloader.local_source_matches(feature, self))
          end
          candidates.find{|path| File.file?(path)}
        end
      end

      # Set up the transactional reloader.  The options are the same as
      # Rack::Unreloader.new, with these additional options (which can be
      # passed at the top level or in the :transactional option hash):
      #
      # :entry :: The name of the constant in the candidate namespace holding
      #           the Rack application.  Defaults to 'App'.
      # :entries :: An array of constant names for services that expose more
      #             than one Rack entry.  Every candidate must define all of
      #             them.  The first entry is the primary application.
      # :approve :: A proc called with a fully prepared candidate during
      #             automatic reloading.  If it returns false or nil, the
      #             candidate is rejected and the current version keeps
      #             serving.  Explicit adoption ignores this proc.
      def initialize(opts={}, unreloader=nil)
        @unreloader = unreloader
        @logger = opts[:logger]
        @entries = Array(opts[:entries] || opts.fetch(:entry, 'App'))
        @entry_constant = @entries.first
        if @entry_constant.nil? && !opts[:app_block]
          raise ArgumentError, 'transactional reloading requires an :entry, :entries, or an application block'
        end
        @app_block = opts[:app_block]
        @approve = opts[:approve] || proc{true}
        @cooldown = opts.fetch(:cooldown, 1)
        @last = Time.at(0)
        @source_specs = []
        @unloads = []
        @current = nil
        @version = 0
        @prepare_lock = Monitor.new
        @state_lock = Monitor.new
        @auto_lock = Mutex.new
      end

      # The active candidate, if any.
      attr_reader :current
      alias active_candidate current

      # The unreloader that owns this transactional reloader, if any.
      attr_reader :unreloader

      # The version number of the active candidate.  Returns nil before the
      # first version has been adopted.
      def version
        candidate = @state_lock.synchronize{@current}
        candidate && candidate.version
      end
      alias active_version version

      # All unload records, in the order versions were unloaded.  Failed,
      # rejected, and superseded candidates each leave a record.
      def unloads
        @state_lock.synchronize{@unloads.dup}
      end

      # The unload records for a specific candidate version.
      def unloads_for(version)
        unloads.select{|record| record.version == version}
      end

      # Whether the candidate with the given version has been unloaded.
      def unloaded?(version)
        unloads.any?{|record| record.version == version}
      end

      # Constants introduced by a candidate that are also visible from Object.
      # Candidate constants are defined in an isolated namespace, so this should
      # always be empty.  It is useful for asserting isolation in development
      # and tests.
      def leaked_constants(candidate=nil)
        candidate ||= @state_lock.synchronize{@current}
        return [] unless candidate
        candidate.constant_names.select do |name|
          top = name.split('::').first
          Object.const_defined?(top, false)
        end
      end

      # Registrations for the active version only.  A failed, rejected, or
      # superseded candidate's registrations are never returned.
      def registrations
        candidate = @state_lock.synchronize{@current}
        candidate ? candidate.registrations : {}
      end

      # The files registered for the active version, sorted.
      def registered_files
        candidate = @state_lock.synchronize{@current}
        candidate ? candidate.registered_files : []
      end

      # Add source files to monitor and load into future candidates.  All
      # files are loaded when a candidate is prepared; a source file that is
      # itself required during boot (from another source file) is loaded into
      # the candidate currently being built.  The first version is started by
      # the first request, or explicitly with #start!.
      def require_dependencies(paths, opts={}, &block)
        specs = Array(paths).flatten
        add_source_specs(specs)

        # Each require only registers files for the next candidate.  This
        # allows several entry files to be registered before the first version
        # is built.  The first version is started by the first request, or
        # explicitly with #start!.
        nil
      end

      # Record source specifications for future candidates.  Returns self so
      # calls can be chained.
      def add_source_specs(specs)
        @state_lock.synchronize do
          @source_specs.concat(Array(specs).flatten)
          @source_specs.uniq!
        end
        self
      end

      # Prepare a complete candidate from the tracked source files (plus any
      # additional paths given), without changing the current version.  Raises
      # if loading fails or the application object cannot be resolved; the
      # partially constructed candidate is unloaded first, so a later prepare
      # can try again normally.
      def prepare(paths=nil)
        @prepare_lock.synchronize do
          @version += 1
          candidate = Candidate.new(self, @version)
          begin
            roots = candidate_roots(paths)
            raise ArgumentError, 'transactional reloader has no source files; call require first' if roots.empty?
            candidate.entry_directory = File.dirname(roots.first)
            previous = TransactionalReloader.current_candidate
            Thread.current[THREAD_CANDIDATE] = candidate
            begin
              roots.each{|file| candidate.load_path(file)}
              candidate.resolve_app(@entry_constant, @app_block, @entries)
            ensure
              Thread.current[THREAD_CANDIDATE] = previous
            end
            log("Prepared candidate version #{candidate.version}")
            candidate
          rescue ApplicationNotFound => exception
            candidate.mark_failed!(exception)
            candidate.unload!(:incomplete, false)
            # A missing application object during boot usually means that not
            # all of the entry files have been registered yet.  Do not consume
            # a version number or record an unload in that case.
            @version -= 1 if !@current
            log("Candidate version #{candidate.version} has no application yet")
            raise
          rescue Exception => exception
            candidate.mark_failed!(exception)
            candidate.unload!(:failed)
            log("Failed to prepare candidate version #{candidate.version}: #{exception.class}: #{exception.message}")
            raise
          end
        end
      end
      alias prepare_candidate prepare

      # Adopt a prepared candidate as the current version.  Requests that have
      # already started continue using the previous version and it is unloaded
      # after its last active request finishes.  Returns the adopted candidate.
      def adopt(candidate)
        raise ArgumentError, 'invalid transactional candidate' unless candidate.is_a?(Candidate)
        old = nil
        @prepare_lock.synchronize do
          @state_lock.synchronize do
            return candidate if candidate.equal?(@current)
            unless candidate.prepared?
              raise ArgumentError, "candidate version #{candidate.version} is not prepared (#{candidate.state})"
            end
            old = @current
            @current = candidate
            candidate.mark_active!
            old.mark_retired! if old
          end
          log("Adopted candidate version #{candidate.version}")
          old.unload!(:superseded) if old && old.active_request_count.zero?
        end
        candidate
      end
      alias adopt_candidate adopt
      alias publish_candidate adopt
      alias commit_candidate adopt
      alias activate_candidate adopt

      # Reject a prepared candidate without changing the current version.
      # Its constants and registrations are removed, and a later prepare can
      # build a new candidate normally.
      def reject(candidate)
        raise ArgumentError, 'invalid transactional candidate' unless candidate.is_a?(Candidate)
        @state_lock.synchronize do
          raise ArgumentError, 'cannot reject the active version' if candidate.equal?(@current)
        end
        raise ArgumentError, "candidate version #{candidate.version} is not prepared (#{candidate.state})" unless candidate.prepared?
        log("Rejected candidate version #{candidate.version}")
        candidate.unload!(:rejected)
        nil
      end

      # Prepare a candidate and offer it to the approval proc.  Returns the
      # adopted candidate if approved (and switches to it), or nil if the
      # candidate was rejected.  Loading errors are raised after the current
      # version has been kept.  This is the explicit equivalent of the
      # automatic approval used by #reload!.
      def offer(paths=nil)
        candidate = prepare(paths)
        if @approve.call(candidate)
          adopt(candidate)
        else
          log("Candidate version #{candidate.version} was rejected during approval")
          reject(candidate)
          nil
        end
      end
      alias approve_offer offer
      alias reject_candidate reject
      alias discard_candidate reject

      # Set the approval proc used by #reload! and #offer.  Returning false or
      # nil from the proc rejects the candidate and keeps the current version.
      def approve=(proc)
        @approve = proc || proc{true}
      end

      # Adopt a candidate only if the approval proc accepts it.  Returns the
      # adopted candidate or nil.
      def adopt_if_approved(candidate)
        if @approve.call(candidate)
          adopt(candidate)
        else
          log("Candidate version #{candidate.version} was rejected during approval")
          reject(candidate)
          nil
        end
      end

      # Prepare and adopt the first version.  Used automatically on the first
      # request (or when #start! is called explicitly after all entry files
      # have been registered).  Raises loading errors.
      def start!
        if candidate = @state_lock.synchronize{@current}
          return candidate
        end
        @prepare_lock.synchronize do
          if candidate = @state_lock.synchronize{@current}
            return candidate
          end
          candidate = prepare
          adopt(candidate)
        end
        candidate
      end
      alias publish! start!
      alias boot! start!

      # Check for changed source files and try to publish a new version.
      # Loading failures and rejected candidates leave the current version
      # serving.  Returns the adopted candidate, or nil if nothing was adopted.
      # If +raise_errors+ is true, a loading error is raised after the current
      # version has been preserved.
      def reload!(raise_errors=true)
        if @state_lock.synchronize{@current.nil?}
          begin
            return start!
          rescue Exception
            raise if raise_errors
            return nil
          end
        end
        return nil unless files_changed?
        begin
          candidate = prepare
          adopt_if_approved(candidate)
        rescue Exception => exception
          log("Error preparing candidate: #{exception.class}: #{exception.message}")
          raise if raise_errors
          nil
        end
      end

      # Handle a request.  The active candidate is captured before the
      # application is called, so a switch that happens while the request is
      # running cannot change the version handling that request.  Automatic
      # reloading only adopts a candidate after it has been prepared and
      # approved.
      def call(env, entry=nil)
        auto_reload
        candidate = acquire_candidate
        previous = TransactionalReloader.current_candidate
        Thread.current[THREAD_CANDIDATE] = candidate
        begin
          entry ? candidate.app_for(entry).call(env) : candidate.app.call(env)
        ensure
          Thread.current[THREAD_CANDIDATE] = previous
          unload = nil
          @state_lock.synchronize do
            unload = candidate if candidate.remove_active_request
          end
          unload.unload!(:superseded) if unload
        end
      end

      # The application with the given constant name in the active candidate.
      # Without a name, returns the primary application.
      def app(name=nil)
        candidate = @state_lock.synchronize{@current}
        return nil unless candidate
        name ? candidate.app_for(name) : candidate.app
      end

      # A stable Rack endpoint that resolves its application from the active
      # candidate for every request.  This allows multiple Rack entries defined
      # by the same candidate to be mounted separately while still switching
      # together.
      def endpoint(name=nil)
        TransactionalEndpoint.new(self, name)
      end

      # The candidate currently being built or handling a request in this
      # thread, if any.
      def self.current_candidate
        Thread.current[THREAD_CANDIDATE]
      end

      # Log a message if a logger is configured.
      def log(message)
        @logger.info(message) if @logger
      end

      # Remove all version state.  Mostly useful in tests.
      def clear!
        @state_lock.synchronize do
          @current.unload!(:cleared) if @current
          @current = nil
          @source_specs = []
          @unloads = []
          @version = 0
        end
        nil
      end

      # Record an unload for the candidate.  Called by Candidate#unload!.
      def record_unload(candidate, reason, files, constants)
        record = Unload.new(candidate.version, reason, files, constants)
        @state_lock.synchronize{@unloads << record}
        log("Unloading candidate version #{candidate.version} (#{reason})")
        nil
      end

      # Capture the active candidate and register an active request against it
      # atomically, starting the initial version if necessary.  This prevents a
      # candidate that is being retired concurrently from being unloaded while
      # the request that just captured it is still running.
      def acquire_candidate
        loop do
          candidate = nil
          need_start = false
          @state_lock.synchronize do
            candidate = @current
            if candidate
              candidate.add_active_request
            else
              need_start = true
            end
          end
          return candidate unless need_start
          start!
        end
      end

      def source_specs
        @state_lock.synchronize{@source_specs.dup}
      end

      # All files a new candidate should load: the tracked specs plus files
      # that were discovered lazily by the active version (such as helpers
      # loaded on the first request).
      def candidate_roots(paths=nil)
        roots = Unreloader.expand_directory_paths(source_specs)
        roots.concat(Unreloader.expand_directory_paths(paths)) if paths
        current = @state_lock.synchronize{@current}
        roots.concat(current.registered_files) if current
        roots.uniq
      end

      def files_changed?
        current = @state_lock.synchronize{@current}
        return true unless current
        source_specs.each do |spec|
          Unreloader.expand_directory_paths(spec).each do |file|
            entry = current.registrations[file]
            return true unless entry
            return true if File.mtime(file) > entry[:mtime]
          end
        end
        current.registered_files.any? do |file|
          entry = current.registrations[file]
          !File.file?(file) || File.mtime(file) > entry[:mtime]
        end
      rescue SystemCallError
        true
      end

      def auto_reload
        return unless @cooldown
        now = Time.now
        return if now <= @last + @cooldown
        return unless @auto_lock.try_lock
        begin
          @last = now
          reload!(false)
        rescue Exception => exception
          # A failure to check for changes must not prevent requests from being
          # served by the current version.
          log("Error checking for changes: #{exception.class}: #{exception.message}")
        ensure
          @auto_lock.unlock
        end
      end
    end

    # A Rack endpoint for one application in a transactional candidate.  It
    # resolves the application from the active candidate on each request, so a
    # single candidate can expose multiple Rack entries and they all switch
    # together.
    class TransactionalEndpoint
      def initialize(reloader, name=nil)
        @reloader = reloader
        @name = name
      end

      # The application in the active candidate for this endpoint.
      def app
        @reloader.app(@name)
      end

      def call(env)
        @reloader.call(env, @name)
      end

      def to_s
        "#<#{self.class}#{@name ? " #{@name}" : ''}>"
      end
      alias inspect to_s
    end

    # Convenience constant so the optional class can be referenced as
    # Rack::Unreloader::Transactional after requiring this file.
    Transactional = TransactionalReloader
  end
end
