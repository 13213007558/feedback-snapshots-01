# frozen_string_literal: true
module Psych
  ###
  # A record describing how a value was converted to a Ruby type during a
  # safe load.
  #
  # Records are produced only when a +type_observer+ is supplied to
  # Psych.safe_load.  They intentionally contain no scalar text and no loaded
  # object, so they are safe to forward to a logging or metrics pipeline.
  class TypeDecision
    # The name of the Ruby class that was produced, or would have been
    # produced, by the decision (for example +"Date"+, +"String"+, or
    # +"Foo"+).
    attr_reader :type_code

    # A short, machine-readable explanation of the decision.
    attr_reader :reason

    def initialize type_code:, explicit:, accepted:, reason:
      @type_code = type_code.freeze
      @explicit = explicit
      @accepted = accepted
      @reason = reason.freeze
      freeze
    end

    alias :type :type_code
    alias :type_name :type_code

    # True when the type came from an explicit YAML tag.
    def explicit?
      @explicit
    end

    # True when the type was accepted by the safe loader.
    def accepted?
      @accepted
    end

    # Read a field by name.  Both symbol and string keys are supported, and
    # +:type+ is an alias for +:type_code+.
    def [] key
      case key.to_s
      when 'type', 'type_code', 'type_name' then type_code
      when 'explicit' then explicit?
      when 'accepted', 'status' then accepted?
      when 'reason' then reason
      end
    end

    def to_h
      {
        type: type_code,
        explicit: explicit?,
        accepted: accepted?,
        reason: reason,
      }
    end

    def deconstruct_keys keys
      to_h
    end

    def inspect
      "#<Psych::TypeDecision type=#{type_code} explicit=#{explicit?} accepted=#{accepted?} reason=#{reason}>"
    end
    alias :to_s :inspect
  end
end
