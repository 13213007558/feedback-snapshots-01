# frozen_string_literal: true

require_relative 'migration/store'
require_relative 'migration/packaging'
require_relative 'migration/fencer'
require_relative 'migration/store_worker'
require_relative 'migration/gateway'
require_relative 'migration/executor'
require_relative 'migration/worker'
require_relative 'migration/canceller'
require_relative 'migration/schema'

module Migration
  def self.stores
    [Store.from_env(:old), Store.from_env(:new)]
  end
end
