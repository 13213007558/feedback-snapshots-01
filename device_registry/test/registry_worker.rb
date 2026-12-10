# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'device_registry'

path, peer = ARGV
store = DeviceRegistry.open(path)
20.times do |i|
  store.retire(device_id: 'dev-1', request_id: "#{peer}-ret-#{i}")
  store.register(device_id: 'dev-1', request_id: "#{peer}-reg-#{i}")
end
store.close
