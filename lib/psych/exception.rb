# frozen_string_literal: true
module Psych
  class Exception < RuntimeError
  end

  class BadAlias < Exception
  end

  # Subclasses `BadAlias` for backwards compatibility
  class AliasesNotEnabled < BadAlias
    def initialize
      super "Alias parsing was not enabled. To enable it, pass `aliases: true` to `Psych::load` or `Psych::safe_load`."
    end
  end

  # Subclasses `BadAlias` for backwards compatibility
  class AnchorNotDefined < BadAlias
    def initialize anchor_name
      super "An alias referenced an unknown anchor: #{anchor_name}"
    end
  end

  class DisallowedClass < Exception
    # The operation that was attempted, such as +"load"+ or +"dump"+.
    attr_reader :action

    # The name of the class that was not permitted.
    attr_reader :klass_name

    def initialize action, klass_name
      @action = action
      @klass_name = klass_name
      super "Tried to #{action} unspecified class: #{klass_name}"
    end
  end
end
