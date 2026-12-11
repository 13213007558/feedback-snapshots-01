# Minimal shim so test_helper can load where the development gems aren't
# installed. Covers only the `any_instance.stubs(:method).returns/raises`
# pattern used by the tests exercised here, and restores stubs after each test.
module Mocha
  RESTORE = []

  class Stubber
    def initialize(owner, method_name)
      @owner = owner
      @method_name = method_name
    end

    def returns(value)
      define { |*_args, **_kwargs| value }
    end

    def raises(error)
      define { |*_args, **_kwargs| raise error }
    end

    def at_least_once = self
    def with(*args, &block)
      @callback = block
      self
    end

    private
      def define(&block)
        owner = @owner
        name = @method_name
        if owner.method_defined?(name) || owner.private_method_defined?(name)
          Mocha::RESTORE << [ owner, name, owner.instance_method(name) ]
        else
          Mocha::RESTORE << [ owner, name, nil ]
        end
        owner.send(:define_method, name, &block)
        self
      end
  end

  module AnyInstance
    def stubs(method_name)
      Mocha::Stubber.new(self, method_name)
    end

    def expects(method_name)
      Mocha::Stubber.new(self, method_name)
    end

    def unstub(method_name)
      Mocha.reset!
      self
    end
  end

  def self.reset!
    RESTORE.reverse_each do |owner, name, original|
      if original
        owner.send(:define_method, name, original)
        owner.send(:private, name) if original.owner == owner && owner.private_method_defined?(name)
      else
        owner.send(:remove_method, name) if owner.method_defined?(name)
      end
    end
    RESTORE.clear
  end
end

class Module
  def any_instance
    extend Mocha::AnyInstance unless singleton_class.include?(Mocha::AnyInstance)
    self
  end
end

module MochaResetHook
  def teardown(...)
    super
  ensure
    Mocha.reset!
  end
end

ActiveSupport::TestCase.prepend(MochaResetHook) if defined?(ActiveSupport::TestCase)

# Class-level stubs: `SomeModel.stubs(:method).returns(value)`.
module Mocha
  class ClassStubber
    def initialize(owner, method_name)
      @owner = owner
      @method_name = method_name
    end

    def returns(value)
      define { |*_args, **_kwargs| value }
    end

    def raises(error)
      define { |*_args, **_kwargs| raise error }
    end

    def at_least_once = self

    def with(*args, &block)
      @callback = block
      self
    end

    private
      def define(&block)
        owner = @owner
        name = @method_name
        singleton = owner.singleton_class
        if singleton.method_defined?(name) || singleton.private_method_defined?(name)
          Mocha::RESTORE << [ singleton, name, singleton.instance_method(name) ]
        else
          Mocha::RESTORE << [ singleton, name, nil ]
        end
        callback = @callback
        if callback
          singleton.send(:define_method, name) { |*args, **kwargs| callback.call(*args, **kwargs) }
        else
          singleton.send(:define_method, name, &block)
        end
        self
      end
  end

  module ClassStubs
    def stubs(method_name)
      Mocha::ClassStubber.new(self, method_name)
    end
  end
end

class Module
  def stubs(method_name)
    extend Mocha::ClassStubs unless singleton_class.include?(Mocha::ClassStubs)
    Mocha::ClassStubber.new(self, method_name)
  end
end

# Instance stubs: `object.stubs(:method).returns(value)`.
module Mocha
  class InstanceStubber < ClassStubber
  end
end

class Object
  def stubs(method_name)
    Mocha::ClassStubber.new(self, method_name)
  end
end

class Object
  def unstub(method_name)
    if singleton_class.method_defined?(method_name) || singleton_class.private_method_defined?(method_name)
      singleton_class.send(:remove_method, method_name)
    end
    self
  end
end

# Expectations: `object.expects(:method).raises(error)` / `.at_least_once`.
module Mocha
  module Expectation
    def expects(method_name)
      Mocha::ClassStubber.new(self, method_name)
    end
  end
end

class Object
  def expects(method_name)
    Mocha::ClassStubber.new(self, method_name)
  end
end

# Minitest-style one-off stubs: `object.stub(:method, value) { ... }`.
class Object
  def stub(method_name, value = nil, callable: nil, &block)
    value = callable if callable
    original = singleton_class.instance_method(method_name) if singleton_class.method_defined?(method_name)
    singleton_class.send(:define_method, method_name) { |*_args, **_kwargs| value }
    yield
  ensure
    if original
      singleton_class.send(:define_method, method_name, original)
    else
      singleton_class.send(:remove_method, method_name) if singleton_class.method_defined?(method_name)
    end
  end
end

# Any object responding like a test double for the supervisor tests.
class Object
  def stub(*args, **attributes)
    return Struct.new(*attributes.keys, keyword_init: true).new(**attributes) unless attributes.empty?
    return yield(*args) if args.empty? && block_given?
    self
  end
end
