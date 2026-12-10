# frozen_string_literal: true

require 'minitest/autorun'
require 'fileutils'
require 'tmpdir'

$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'device_registry'

module RegistryTestCase
  def new_store(name = self.name)
    path = File.join(@dir, "#{name.gsub(/[^a-z0-9_]+/i, '_')}.db")
    DeviceRegistry.open(path)
  end

  def setup
    @dir = Dir.mktmpdir('device_registry')
  end

  def teardown
    FileUtils.rm_rf(@dir)
  end

  def db_path(store)
    store.db.opts[:database]
  end
end
