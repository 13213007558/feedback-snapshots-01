require 'pathname'
require 'net/scp/errors'

module Net; class SCP

  # An approval scope for SCP transfers.
  #
  # A Scope is the authorization boundary for one or more #upload/#download
  # calls. Approval is never based on the display name that appears in the
  # SCP protocol (the basename of a `C`/`D` directive or a progress report):
  # the same leaf name can occur in several subdirectories, and a caller may
  # hand over an IO object whose announced name collides with an approved
  # file. Instead every member is checked against the *actual* identities the
  # state machine is about to process:
  #
  # * for a recursive upload, the real local source path and the logical
  #   remote destination path built from the request target and the announced
  #   directory chain;
  # * for an upload of a caller-opened IO, the IO object itself (and its
  #   backing +path+ when it is a File) and the remote target argument;
  # * for a recursive download, the logical remote source path and the real
  #   local path the client is about to create or write;
  # * for a download into a caller-opened IO, the requested remote source and
  #   the caller-owned sink IO (and its backing +path+).
  #
  #   scope = Net::SCP::Scope.new
  #   scope.register("/data/archive/team-a", "/incoming/archive/team-a",
  #                  :direction => :upload)
  #   scp.upload!("/data/archive", "/incoming",
  #               :recursive => true, :scope => scope)
  #
  # Registering a directory pair approves the whole component-wise subtree on
  # both sides. Registrations persist on the Scope, so the same scope can be
  # reused for a recursive transfer and for caller-IO transfers and already
  # registered files keep copying. Every evaluation is recorded as a
  # {Decision} in #decisions (and per channel in +channel[:scope_decisions]+),
  # so approved members, their content paths and rejected items can be
  # reconciled with what the channel really handled.
  #
  # A Scope may also be constructed with a callable approver, or the
  # +:scope+ option may be an Array of +[source, target]+ pairs or a Hash
  # mapping sources to targets. With no scope option, every member is allowed
  # and the historical behavior is unchanged.
  class Scope
    # The member offered to a scope for approval.
    #
    # @!attribute direction
    #   @return [Symbol] :upload or :download
    # @!attribute kind
    #   @return [Symbol] :file or :directory
    # @!attribute source
    #   @return [String, IO, Object] the actual source identity (expanded
    #     local path for upload, logical remote path for download, or the
    #     caller-owned IO)
    # @!attribute target
    #   @return [String, IO, Object] the actual target identity (logical
    #     remote path for upload, expanded local path for download, or the
    #     caller-owned sink IO)
    # @!attribute name
    #   @return [String] the SCP display basename; diagnostic only
    # @!attribute io
    #   @return [IO, nil] the caller-owned IO when the member is an IO item
    Entry = Struct.new(:direction, :kind, :source, :target, :name, :io,
                       keyword_init: true)

    # The recorded outcome of one scope evaluation.
    Decision = Struct.new(:entry, :allowed, :reason, keyword_init: true) do
      def allowed?
        allowed
      end
    end

    # A registered approval rule: an actual source/target pair, optionally
    # limited to one direction. Directory rules match their whole subtree.
    Registration = Struct.new(:source, :target, :direction, keyword_init: true)

    # @return [Array<Registration>] the registered pairs
    attr_reader :registrations

    # @return [Array<Decision>] every evaluation made through this scope,
    #   across all transfers using it
    attr_reader :decisions

    # When true, a transfer that processed rejected members raises
    # {ScopeError} once it has finished the approved members. Defaults to
    # false: rejected members are skipped and reported, approved ones continue.
    attr_accessor :strict

    def strict?
      @strict
    end

    # @param rules [Scope, Array, Hash, Proc, nil] initial registrations or an
    #   approver callable
    # @param strict [Boolean] whether rejected members make the transfer fail
    # @yield [Entry] optional approver; may also take +(source, target)+ for a
    #   proc/lambda with arity 2
    def initialize(rules = nil, strict: false, &approver)
      @strict = strict
      @approver = approver
      @registrations = []
      @decisions = []
      register_rules(rules) if rules
    end

    # Registers an allowed actual +source+ -> +target+ pair.
    #
    # For an upload, +source+ is a local path/IO and +target+ is the logical
    # remote destination. For a download the roles are reversed. Pass
    # +:direction => :upload+ or +:download+ to bind the rule to one direction;
    # otherwise it applies to both. A directory pair matches every descendant
    # by component-wise path prefix. Calling this repeatedly with the same
    # pair keeps the file registered; the scope is safe to reuse across
    # transfers.
    #
    # Also accepts an Array of +[source, target]+ pairs as the single
    # argument for bulk registration.
    #
    # @return [self]
    def register(source, target = nil, direction: nil)
      if target.nil? && array_of_pairs?(source)
        source.each { |pair| register(pair[0], pair[1], direction: direction) }
        return self
      end

      raise ArgumentError, 'scope registration requires a source and a target' if target.nil?

      @registrations << Registration.new(
        source: source,
        target: target,
        direction: direction&.to_sym
      )
      self
    end
    alias allow register

    # Convenience for +scope << [source, target]+.
    def <<(pair)
      raise ArgumentError, 'scope << expects a [source, target] pair' unless pair.is_a?(Array) && pair.size == 2

      register(pair[0], pair[1])
      self
    end

    def array_of_pairs?(value)
      value.is_a?(Array) && !value.empty? && value.all? { |element| element.is_a?(Array) && element.size == 2 }
    end

    # Evaluates +entry+ against the scope and records a {Decision}.
    # @return [Decision]
    def authorize(entry)
      allowed, reason = evaluate(entry)
      decision = Decision.new(entry: entry, allowed: allowed, reason: reason)
      @decisions << decision
      decision
    end

    # Returns true when +entry+ is allowed, recording the decision.
    def allows?(entry)
      authorize(entry).allowed?
    end

    # Records a decision without re-evaluating (used for members eagerly
    # enumerated under a skipped directory).
    def record_decision(entry, allowed, reason)
      decision = Decision.new(entry: entry, allowed: allowed, reason: reason)
      @decisions << decision
      decision
    end

    # @return [Array<Decision>] all rejected evaluations
    def rejected_decisions
      @decisions.reject(&:allowed?)
    end

    # Invokes an approver callable with an {Entry}, adapting to the common
    # +(entry)+ and +(source, target)+ signatures (including lambdas whose
    # arity would reject the wrong argument count).
    def self.invoke(callable, entry)
      return callable.call(entry) unless callable.respond_to?(:arity)

      case callable.arity
      when 0 then callable.call
      when 2 then callable.call(entry.source, entry.target)
      when 1 then callable.call(entry)
      else
        callable.call(entry)
      end
    rescue ArgumentError
      callable.call(entry.source, entry.target)
    end

    private

    def register_rules(rules)
      case rules
      when Scope
        rules.registrations.each { |registration| register(registration.source, registration.target, direction: registration.direction) }
        @approver ||= rules.instance_variable_get(:@approver)
      when Array
        rules.each { |pair| register(pair[0], pair[1]) }
      when Hash
        rules.each { |source, target| register(source, target) }
      when Proc
        @approver ||= rules
      when nil
        # nothing to register
      else
        if rules.respond_to?(:call) || rules.respond_to?(:allows?) || rules.respond_to?(:allow?)
          approver_object = rules
          @approver ||= proc { |entry| invoke_approver_object(approver_object, entry) }
        else
          raise ArgumentError, 'unsupported scope rules: expected a Scope, Array of pairs, Hash, Proc or callable'
        end
      end
    end

    def invoke_approver_object(object, entry)
      if object.respond_to?(:allows?)
        Scope.invoke(object.method(:allows?), entry)
      elsif object.respond_to?(:allow?)
        Scope.invoke(object.method(:allow?), entry)
      else
        object.call(entry)
      end
    end

    def evaluate(entry)
      if @approver
        allowed = Scope.invoke(@approver, entry)
        return [!!allowed, allowed ? :approver : :denied_by_approver]
      end

      registration = matching_registration(entry)
      registration ? [true, :registered] : [false, :not_registered]
    end

    def matching_registration(entry)
      @registrations.find do |registration|
        direction_matches?(registration.direction, entry.direction) &&
          identities_match?(registration.source, entry, :source) &&
          identities_match?(registration.target, entry, :target)
      end
    end

    def direction_matches?(registered_direction, entry_direction)
      registered_direction.nil? || registered_direction == entry_direction.to_sym
    end

    # The source side is local for upload and remote for download; the target
    # side is the reverse. IO-like values are keyed by object identity plus
    # their backing path when available.
    def identities_match?(registered_value, entry, side)
      entry_value = side == :source ? entry.source : entry.target
      side_kind = (entry.direction == :upload) == (side == :source) ? :local : :remote

      registered_keys = identity_keys(registered_value, side_kind)
      entry_keys = identity_keys(entry_value, side_kind)
      keys_overlap?(registered_keys, entry_keys)
    end

    def identity_keys(value, side_kind)
      case value
      when String, Pathname
        path = value.to_s
        [side_kind == :local ? [:fs, File.expand_path(path)] : [:remote, normalize_remote_path(path)]]
      else
        keys = [[:io, value.object_id]]
        if value.respond_to?(:path) && value.path
          keys << [:fs, File.expand_path(value.path)]
        end
        keys
      end
    end

    def keys_overlap?(registered_keys, entry_keys)
      registered_keys.any? do |registered_key|
        entry_keys.any? { |entry_key| same_or_prefix?(registered_key, entry_key) }
      end
    end

    def same_or_prefix?(registered_key, entry_key)
      return false if registered_key.first != entry_key.first

      kind, registered_path = registered_key
      _entry_kind, entry_path = entry_key
      return registered_path == entry_path if kind == :io || kind == :raw

      registered_path == entry_path ||
        entry_path.start_with?("#{registered_path}/") ||
        entry_path.start_with?("#{registered_path}\\")
    end

    def normalize_remote_path(path)
      path.to_s.tr('\\', '/')
    end
  end

end; end
