# frozen_string_literal: true

require 'active_support'
require 'active_support/cache'

# Wraps a real in-memory ActiveSupport cache. Reads always go to the wrapped
# store, while writes/increments can be failed selectively per key substring
# so a layered quota test can stop the second layer only.
class FaultInjectingStore
  attr_reader :store, :increments, :writes

  def initialize(store = ActiveSupport::Cache::MemoryStore.new)
    @store = store
    @failing = []
    @increments = Hash.new(0)
    @writes = []
  end

  def fail_key!(substring)
    @failing << substring.to_s
    self
  end

  def heal!
    @failing.clear
    self
  end

  def read(name, options = nil, **kwargs)
    store.read(name, **(options || {}).merge(kwargs))
  end

  def write(name, value, options = nil, **kwargs)
    raise IOError, "store unavailable for #{name}" if failing?(name)

    @writes << name
    store.write(name, value, **(options || {}).merge(kwargs))
  end

  def increment(name, amount = 1, options = nil, **kwargs)
    raise IOError, "store unavailable for #{name}" if failing?(name)

    @increments[name] += amount
    store.increment(name, amount, **(options || {}).merge(kwargs))
  end

  def delete(name, options = nil, **kwargs)
    store.delete(name, **(options || {}).merge(kwargs))
  end

  def delete_matched(matcher, options = nil, **kwargs)
    store.delete_matched(matcher, **(options || {}).merge(kwargs))
  end

  def raw(name)
    store.read(name)
  end

  private

  def failing?(name)
  @failing.any? { |part| name.include?(part) }
  end
end
