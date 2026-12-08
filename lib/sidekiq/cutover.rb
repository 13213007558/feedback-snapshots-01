# frozen_string_literal: true

require "sidekiq/client"

module Sidekiq
  # Online queue-entry cutover support for batch uploads across two independent
  # Redis instances. See {Sidekiq::Cutover::Gateway}.
  module Cutover
    class Error < StandardError; end
  end
end

require_relative "cutover/receipt"
require_relative "cutover/router"
require_relative "cutover/faults"
require_relative "cutover/gateway"
