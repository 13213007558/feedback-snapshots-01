# frozen_string_literal: true

require "sidekiq"
require "sidekiq/job_util"
require "sidekiq/outbox/schema"
require "sidekiq/outbox/entry"
require "sidekiq/outbox/redis_pusher"
require "sidekiq/outbox/endpoint_registry"
require "sidekiq/outbox/client"
require "sidekiq/outbox/relay"
require "sidekiq/outbox/cutover"

# Transactional outbox for Sidekiq job enqueueing.
#
# Sidekiq's built-in TransactionAwareClient defers the Redis push to an
# after_commit callback. That still loses jobs when Redis is unreachable at
# commit time - exactly what happens during a Redis cutover, especially at the
# tail end of a long transaction whose callback fires seconds later. The
# outbox instead persists the job payload in the application database inside
# the same transaction as the business change; a relay delivers it to Redis
# idempotently once the target is reachable.
module Sidekiq
  module Outbox
    @registry = nil
    @enabled = false

    class << self
      attr_reader :registry

      def enabled?
        @enabled
      end

      # Wire the outbox into Sidekiq. In a Rails initializer:
      #
      #   require "sidekiq/outbox"
      #   Sidekiq::Outbox.configure! do |cfg|
      #     cfg.entry_model_base = ApplicationRecord
      #   end
      #   Sidekiq::Outbox.enable!
      #
      def configure!
        yield Config if block_given?
        true
      end

      # Make Sidekiq::Job#perform_async write outbox rows instead of pushing
      # to Redis directly.
      def enable!
        Sidekiq.default_job_options["client_class"] = Sidekiq::Outbox::OutboxClient
        Sidekiq::JobUtil::TRANSIENT_ATTRIBUTES << "client_class" unless Sidekiq::JobUtil::TRANSIENT_ATTRIBUTES.include?("client_class")
        @enabled = true
      end

      # Build the default registry from the running Sidekiq configuration and
      # optional extra named endpoints. Pass :old/:new URL options for a
      # cutover.
      def build_registry!(extra_endpoints = {})
        @registry = EndpointRegistry.new
        @registry.register_default(Sidekiq.redis_pool)
        extra_endpoints.each { |name, opts| @registry.register(name, **opts) }
        @registry
      end

      def reset!
        @registry&.shutdown
        @registry = nil
        @enabled = false
      end
    end

    # Holds optional settings. The entry model uses ActiveRecord::Base by
    # default; Rails apps point it at their ApplicationRecord so it shares the
    # primary connection.
    module Config
      class << self
        attr_accessor :batch_size, :poll_interval, :max_attempts, :dedupe_ttl_seconds

        def entry_model_base
          @entry_model_base || ActiveRecord::Base
        end

        def entry_model_base=(base)
          @entry_model_base = base
        end
      end

      self.batch_size = Relay::DEFAULT_BATCH_SIZE
      self.poll_interval = Relay::DEFAULT_POLL_INTERVAL
      self.max_attempts = Relay::DEFAULT_MAX_ATTEMPTS
      self.dedupe_ttl_seconds = RedisPusher::DEFAULT_TTL_SECONDS
    end
  end
end
