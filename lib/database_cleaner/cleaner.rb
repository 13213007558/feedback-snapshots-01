require 'database_cleaner/null_strategy'
require 'database_cleaner/strategy'
require 'forwardable'

module DatabaseCleaner
  class UnknownStrategySpecified < ArgumentError; end

  class Cleaner
    def self.available_strategies(orm_module)
      # introspect publically available constants for descendents of Strategy to get list of strategies
      # ignore classes named Base, because its a common name for a shared base class that adds ORM access stuff to Strategy before being inherited by final concrete class
      # if you're writing an adapter and this method is falsely returning an internal constant that isn't a valid strategy, consider making it private with Module#private_constant.
      orm_module.constants.select do |constant_name|
        ancestors = orm_module.const_get(constant_name).ancestors rescue []
        ancestors.include?(DatabaseCleaner::Strategy)
      end.map do |constant_name|
        underscore(constant_name).to_sym
      end - [:base]
    end

    include Comparable

    def <=>(other)
      [orm, db] <=> [other.orm, other.db]
    end

    def initialize(orm, db: nil)
      @orm = orm
      self.db = db
    end

    attr_reader :orm

    def db=(desired_db)
      @db = self.strategy_db = desired_db
    end

    def db
      @db ||= :default
    end

    def strategy=(args)
      strategy, *strategy_args = args
      @strategy = if strategy.is_a?(Symbol)
        create_strategy(*args)
      elsif strategy_args.empty?
        strategy
      else
        raise ArgumentError, "You must provide a strategy object, or a symbol for a known strategy along with initialization params."
      end

      set_strategy_db @strategy, db
    end

    def strategy
      @strategy ||= NullStrategy.new
    end

    extend Forwardable
    delegate [:start, :clean] => :strategy

    # With no arguments this behaves exactly like the configured strategy:
    # the block runs inside the current strategy's start/clean lifecycle.
    #
    # With arguments it temporarily runs the block under a strategy built
    # just for this call. The strategy instance is resolved up front and is
    # solely responsible for both starting and cleaning, so nested blocks that
    # pick another strategy, or any later change to the registered strategy,
    # can never affect this call's start or its cleanup. The configured
    # default strategy is left untouched.
    def cleaning(*args, &block)
      return strategy.cleaning(&block) if args.empty?

      temporary_strategy = build_strategy(*args)
      temporary_strategy.cleaning(&block)
    end

    def clean_with(*args)
      strategy = build_strategy(*args)
      strategy.clean
      strategy
    end

    private

    def build_strategy(*args)
      selected, *selected_args = args
      strategy = if selected.is_a?(Symbol)
        create_strategy(*args)
      elsif selected_args.empty?
        selected
      else
        raise ArgumentError, "You must provide a strategy object, or a symbol for a known strategy along with initialization params."
      end

      set_strategy_db strategy, db
      strategy
    end

    def strategy_db=(desired_db)
      set_strategy_db(strategy, desired_db)
    end

    def set_strategy_db(strategy, desired_db)
      if strategy.respond_to? :db=
        strategy.db = desired_db
      elsif desired_db != :default
        raise ArgumentError, "You must provide a strategy object that supports non default databases when you specify a database"
      end
    end

    def create_strategy(*args)
      strategy, *strategy_args = args
      orm_strategy(strategy).new(*strategy_args)
    end

    def orm_strategy(strategy)
      strategy_module_name = camelize(strategy)
      orm_module.const_get(strategy_module_name)
    rescue NameError
      available_strategies = self.class.available_strategies(orm_module)
      raise UnknownStrategySpecified, "The '#{strategy}' strategy does not exist for the #{orm} ORM!  Available strategies: #{available_strategies.join(', ')}"
    end

    def orm_module
      orm_module_name = camelize(orm)
      DatabaseCleaner.const_get(orm_module_name)
    end

    # copied from ActiveSupport to avoid adding it as a dependency

    def camelize(term)
      string = term.to_s
      string = string.sub(/^[a-z\d]*/) { |match| match.capitalize }
      string.gsub!(/(?:_|(\/))([a-z\d]*)/i) { "#{$1}#{$2.capitalize}" }
      string.gsub!("/", "::")
      string
    end

    def self.underscore(camel_cased_word)
      return camel_cased_word unless /[A-Z-]|::/.match?(camel_cased_word)
      word = camel_cased_word.to_s.gsub("::", "/")
      word.gsub!(/([A-Z\d]+)([A-Z][a-z])/, '\1_\2')
      word.gsub!(/([a-z\d])([A-Z])/, '\1_\2')
      word.tr!("-", "_")
      word.downcase!
      word
    end
    private_class_method :underscore
  end
end
