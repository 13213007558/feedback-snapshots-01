# frozen_string_literal: true
require_relative 'omap'
require_relative 'set'

module Psych
  class ClassLoader # :nodoc:
    BIG_DECIMAL = 'BigDecimal'
    COMPLEX     = 'Complex'
    DATA        = 'Data' unless RUBY_VERSION < "3.2"
    DATE        = 'Date'
    DATE_TIME   = 'DateTime'
    ENCODING    = 'Encoding'
    EXCEPTION   = 'Exception'
    OBJECT      = 'Object'
    PSYCH_OMAP  = 'Psych::Omap'
    PSYCH_SET   = 'Psych::Set'
    RANGE       = 'Range'
    RATIONAL    = 'Rational'
    REGEXP      = 'Regexp'
    STRUCT      = 'Struct'
    SYMBOL      = 'Symbol'

    def initialize
      @cache = CACHE.dup
    end

    def load klassname
      return nil if !klassname || klassname.empty?

      find klassname
    end

    def symbolize sym
      symbol
      sym.to_sym
    end

    constants.each do |const|
      konst = const_get const
      class_eval <<~RUBY, __FILE__, __LINE__ + 1
        def #{const.to_s.downcase}
          load #{konst.inspect}
        end
      RUBY
    end

    private

    def find klassname
      @cache[klassname] ||= resolve(klassname)
    end

    def resolve klassname
      name    = klassname
      retried = false

      begin
        path2class(name)
      rescue ArgumentError, NameError => ex
        unless retried
          name    = "Struct::#{name}"
          retried = ex
          retry
        end
        raise retried
      end
    end

    CACHE = Hash[constants.map { |const|
      val = const_get const
      begin
        [val, ::Object.const_get(val)]
      rescue
        nil
      end
    }.compact].freeze

    class Restricted < ClassLoader
      def initialize classes, symbols, class_approver: nil
        @classes = classes
        @symbols = symbols
        @class_approver = class_approver
        super()
      end

      def symbolize sym
        return super if @symbols.empty?

        if @symbols.include? sym
          super
        else
          raise DisallowedClass.new('load', 'Symbol')
        end
      end

      private

      def find klassname
        return super if @classes.include? klassname

        # The decision is made before any instance of the requested class
        # exists, and an approval is remembered only for the lifetime of this
        # loader, i.e. a single safe_load call.
        klass = resolve(klassname)
        if @class_approver.nil? || !@class_approver.call(klass)
          raise DisallowedClass.new('load', klassname)
        end
        @cache[klassname] = klass
      rescue DisallowedClass
        raise
      rescue StandardError
        # A class that cannot be resolved, or an approver that fails, falls
        # back to the same safe behavior as a missing permission.
        raise DisallowedClass.new('load', klassname)
      end
    end
  end
end
