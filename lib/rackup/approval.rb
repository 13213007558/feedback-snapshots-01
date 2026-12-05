# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require 'digest'
require 'json'
require 'set'

module Rackup
  # An optional launch-time approval policy that binds the real startup path
  # to the operations approval table for the current launch.
  #
  # The policy answers two questions, both at the moment the corresponding
  # material is actually read or resolved:
  #
  # 1. Which exact version of +config.ru+ may be evaluated? The final bytes
  #    read from the configured path are fingerprinted (SHA-256) and matched
  #    against the approved config records *before* `Rack::Builder` parses or
  #    evaluates the file. A normal deployment that replaces the file with
  #    different content therefore stops the launch before any config code
  #    runs.
  # 2. Which registered handler may serve? The requested selector (the
  #    `-s/--server` value or the `RACKUP_HANDLER`/`RACK_HANDLER` default) is
  #    checked against the approved registered handler keys before a handler
  #    implementation is loaded, and the resolved handler class is then bound
  #    to its actual registry identity. A display name (the handler's
  #    `#name`/title used for help output) or an environment default string
  #    is never treated as authorization.
  #
  # The policy is strictly opt-in. When `Rackup::Server` has no approval
  # policy (no `:approval` option and no `RACKUP_APPROVAL` manifest), the
  # startup path is byte-for-byte the original behavior.
  #
  # A manifest is a JSON document of the form:
  #
  #   {
  #     "configs": [
  #       {"path": "/srv/app/config.ru", "sha256": "<hex digest>", "version": "v1"}
  #     ],
  #     "handlers": ["puma", "approved_echo"]
  #   }
  #
  # `configs` entries may omit `path` to approve a content version
  # independent of its location. `handlers` entries are canonical registered
  # handler keys (the same names accepted by `rackup -s` and
  # `Rackup::Handler.register`) or fully-qualified handler class names.
  class Approval
    # Raised when the final config version or the resolved handler cannot be
    # tied to the approval material. The launch must stop before the config
    # body is evaluated and before the handler's `run` is invoked.
    class Denied < RuntimeError
      # @!attribute [r] stage
      #   @return [Symbol] the gate that rejected the launch (`:config` or `:handler`).
      attr_reader :stage

      def initialize(message, stage:)
        super(message)
        @stage = stage
      end
    end

    ConfigRecord = Struct.new(:path, :sha256, :version, keyword_init: true) do
      def initialize(attributes = {})
        super()
        attributes.each { |key, value| self[key] = value }
        self.sha256 = sha256.to_s.downcase unless sha256.nil?
      end

      def fingerprint?
        !sha256.nil? && !sha256.empty?
      end
    end

    # Normalize an `:approval` option into an {Approval} policy.
    #
    # @param value [Approval, Hash, String, nil] an existing policy, a manifest
    #   hash, a path to a JSON manifest, or +nil+ (policy disabled).
    # @param observer [#call, Proc, nil] optional callback receiving
    #   `(event_name, details_hash)` gate events.
    # @return [Approval, nil]
    def self.coerce(value, observer: nil)
      return nil if value.nil?

      if value.is_a?(self)
        return value unless observer
        value.observer = observer
        return value
      end

      if value.is_a?(Hash)
        return from_manifest(value, observer: observer)
      end

      if value.is_a?(String)
        if ::File.file?(value)
          return load_file(value, observer: observer)
        end

        raise ArgumentError, "approval manifest not found: #{value.inspect}"
      end

      raise ArgumentError, "unsupported approval policy: #{value.inspect}"
    end

    # Build a policy from a manifest hash (string or symbol keys).
    def self.from_manifest(manifest, observer: nil)
      manifest = manifest || {}

      configs = fetch(manifest, 'configs', :configs) || []
      handlers = fetch(manifest, 'handlers', :handlers) || []

      config_records = Array(configs).map do |entry|
        case entry
        when Hash then ConfigRecord.new(entry.transform_keys(&:to_sym))
        when ConfigRecord then entry
        else ConfigRecord.new(sha256 => entry.to_s)
        end
      end

      new(configs: config_records, handlers: Array(handlers), observer: observer)
    end

    # Load a policy from a JSON approval manifest file (the operations
    # approval table pinned by the release system).
    def self.load_file(path, observer: nil)
      manifest = JSON.parse(::File.binread(path))
      policy = from_manifest(manifest, observer: observer)
      policy.source_path = ::File.expand_path(path)
      policy
    end

    # Convenience constructor that approves the exact bytes currently stored
    # at +config_path+ together with the given handler identities. Useful for
    # rehearsals and for tooling that generates an approval table at release
    # time.
    def self.for_config(config_path, handlers:, version: nil, observer: nil)
      absolute = ::File.expand_path(config_path)
      digest = fingerprint_file(absolute)
      configs = [ConfigRecord.new(path: absolute, sha256: digest, version: version)]
      new(configs: configs, handlers: handlers, observer: observer)
    end

    # SHA-256 fingerprint of the final bytes of a file. Reading the file is
    # safe; only evaluating it would execute config code.
    def self.fingerprint_file(path)
      Digest::SHA256.hexdigest(::File.binread(path))
    end

    attr_reader :config_records, :handler_entries
    attr_accessor :observer, :source_path

    def initialize(configs: [], handlers: [], observer: nil)
      @config_records = Array(configs).map { |record| record.is_a?(ConfigRecord) ? record : ConfigRecord.new(record) }
      @handler_entries = Array(handlers)
      @observer = observer
      @approved_keys = Set.new
      @approved_classes = Set.new
      @approved_class_names = Set.new
      index_handlers!
    end

    # Verify the final config file at +path+ against the approved config
    # versions. Must be called before `Rack::Builder.parse_file` evaluates the
    # file.
    #
    # @return [ConfigRecord] the matching approval record.
    # @raise [Denied] when the file is missing or its version does not match.
    def verify_config!(path)
      absolute = ::File.expand_path(path)

      unless ::File.file?(absolute)
        emit(:config_denied, path: absolute, reason: 'config file not found')
        raise Denied.new("approval denied: configuration file not found: #{absolute}", stage: :config)
      end

      digest = self.class.fingerprint_file(absolute)
      emit(:config_read, path: absolute, sha256: digest, bytes: ::File.size?(absolute))

      record = @config_records.find { |candidate| config_matches?(candidate, absolute, digest) }

      if record
        emit(:config_allowed, path: absolute, sha256: digest, version: record.version)
        record
      else
        approved = @config_records.map { |c| c.sha256[0, 12] }.compact.join(', ')
        emit(:config_denied, path: absolute, sha256: digest, reason: 'final version does not match any approved config')
        raise Denied.new(
          "approval denied: #{absolute} resolves to sha256:#{digest[0, 12]}… " \
          "which is not the approved config version (#{approved.empty? ? 'no config pinned' : approved}); " \
          're-review the replaced configuration before launch',
          stage: :config
        )
      end
    end

    # Gate the requested handler selector before any handler implementation
    # is loaded. A +nil+ selector means automatic selection (`Handler.default`
    # walking puma/falcon/webrick); the resolved class is bound afterwards
    # with {#bind_handler!}.
    #
    # @param selector [String, Symbol, nil] the explicit `-s` value or the
    #   environment-default candidate name.
    # @param source [Symbol] where the selector came from (`:explicit`,
    #   `:default_env`, `:default_pick`).
    # @raise [Denied] when the selector is not an approved registered key.
    def check_selector!(selector, source: :explicit)
      name = selector.nil? ? nil : selector.to_s
      emit(:handler_select, selector: name, source: source)

      return true if name.nil? || name.empty?

      if approved_selector?(name)
        emit(:handler_selector_allowed, selector: name, source: source)
        true
      else
        emit(:handler_denied, selector: name, source: source, reason: 'selector is not an approved registered handler')
        raise Denied.new(
          "approval denied: handler #{name.inspect} (selected via #{source}) is not on the approved handler list; " \
          'display names and environment defaults are not loading permission',
          stage: :handler
        )
      end
    end

    # Bind the ACTUAL resolved handler class to the approval material after
    # resolution/loading. This is the authoritative identity check: the class
    # must be registered under an approved canonical key or be an approved
    # handler class itself.
    #
    # @param handler [Class, Module] the object returned by `Rackup::Handler.get`/`default`.
    # @param selector [String, nil] the selector used for resolution (for reporting).
    # @param source [Symbol] selection source.
    # @raise [Denied] when the actual handler is not approved.
    def bind_handler!(handler, selector: nil, source: :explicit)
      keys = Rackup::Handler.keys_for(handler)
      allowed = handler_approved?(handler)

      emit(:handler_bound, selector: selector&.to_s, source: source, handler: handler.inspect,
                           registered_keys: keys, approved: allowed)

      unless allowed
        emit(:handler_denied, selector: selector&.to_s, source: source, handler: handler.inspect,
                             registered_keys: keys, reason: 'resolved handler is not the registered approved handler')
        raise Denied.new(
          "approval denied: resolved handler #{handler.inspect} (registered as #{keys.inspect}) " \
          'is not an approved registered handler; the launch will not call its run method',
          stage: :handler
        )
      end

      true
    end

    # Whether the resolved handler object is itself an approved identity.
    def handler_approved?(handler)
      return true if @approved_classes.include?(handler)

      registered_keys = Rackup::Handler.keys_for(handler)
      return true if registered_keys.any? { |key| @approved_keys.include?(key) }

      @approved_class_names.any? do |class_name|
        resolved = resolve_constant(class_name)
        resolved.equal?(handler)
      end
    end

    # Fire an observer callback. Observers may be a Proc or any object
    # responding to `#call`. Observer errors must never weaken the gate.
    def emit(event, details = {})
      return unless @observer

      if @observer.respond_to?(:call)
        @observer.call(event, details)
      else
        @observer.send(:approval_event, event, details)
      end
    rescue StandardError => error
      warn "Rackup::Approval observer failed (#{event}): #{error.class}: #{error.message}"
    end

    private

    def self.fetch(manifest, string_key, symbol_key)
      manifest[string_key] || manifest[symbol_key]
    end

    private_class_method :fetch

    def index_handlers!
      @handler_entries.each do |entry|
        case entry
        when Class, Module
          @approved_classes << entry
        when Symbol
          @approved_keys << entry
        when String
          if entry.include?('::')
            @approved_class_names << entry
            resolved = resolve_constant(entry)
            @approved_classes << resolved if resolved
          else
            @approved_keys << entry.to_sym
          end
        end
      end
    end

    def approved_selector?(name)
      return true if @approved_keys.include?(name.to_sym)
      return true if @approved_class_names.include?(name)

      resolved = resolve_constant(name)
      return true if resolved && @approved_classes.include?(resolved)

      false
    end

    def config_matches?(record, absolute_path, digest)
      return false unless record.fingerprint? && record.sha256 == digest

      record_path = record.path
      return true if record_path.nil? || record_path.to_s.empty?

      ::File.expand_path(record_path) == absolute_path
    end

    def resolve_constant(name)
      Object.const_get(name, false)
    rescue NameError
      nil
    end
  end
end
