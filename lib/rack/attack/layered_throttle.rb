# frozen_string_literal: true

require 'digest'
require 'securerandom'

module Rack
  class Attack
    # A throttle composed of several independent counters ("layers"), where
    # every layer must accept the request. Each attempt is journaled in a
    # QuotaLedger before any counter is touched.
    #
    # If a later layer's store fails after earlier layers were counted, the
    # entry stays pending and the caller gets 503 with a wait range. Passing
    # the retry token again, or calling #settle_pending! after the store
    # recovers, charges only the layers that did not land. Layers recorded as
    # counted are never incremented twice.
    class LayeredThrottle
      MANDATORY_OPTIONS = [:layers, :period].freeze
      COUNTED = 'counted'
      FAILED = 'failed'

      Layer = Struct.new(:name, :scope, :limit, :period, :discriminator, :store) do
        def counter_key(throttle_name)
          "#{throttle_name}/#{name}:#{scope}:#{discriminator}"
        end
      end

      attr_reader :name, :period, :type, :layer_specs

      def initialize(name, options, &block)
        @name = name
        @block = block
        @type = options.fetch(:type, :throttle)
        MANDATORY_OPTIONS.each do |opt|
          raise ArgumentError, "Must pass #{opt.inspect} option" unless options[opt]
        end
        @period = options[:period]
        @layer_specs = build_layer_specs(options[:layers])
      end

      def cache
        Rack::Attack.cache
      end

      def ledger
        @ledger ||= QuotaLedger.new(cache)
      end

      def matched_by?(request)
        layers = layers_for(request)
        return false if layers.empty?

        token = token_for(request)
        if token
          lookup = lookup_entry(ref_for(token, layers))
          if lookup[:unavailable]
            entry = new_entry(layers, ref_for(token, layers), token)
            error = Rack::Attack::MissingStoreError.new('quota ledger unavailable')
            entry['pending_layer'] = layers.first.name
            return pending_response(request, layers, entry, error)
          end

          entry = lookup[:entry]
          if entry && entry['state'] == 'settled'
            return replay_settled(request, layers_from_entry(entry), entry)
          end

          if entry && entry['state'] == 'pending'
            return continue_entry(request, layers_from_entry(entry), entry)
          end
        end

        token ||= SecureRandom.hex(16)
        entry = new_entry(layers, ref_for(token, layers), token)
        begin
          ledger.create(entry)
        rescue StandardError => e
          entry['error'] = e.class.name
          entry['error_message'] = e.message
          entry['pending_layer'] = layers.first.name
          return pending_response(request, layers, entry, e)
        end

        continue_entry(request, layers, entry)
      end

      # Internal settlement path. Once the failing store is healthy the
      # missing layer is charged without asking the caller to repeat the
      # request. Returns the number of entries settled.
      def settle_pending!
        settled = 0
        remaining = []
        safe_refs.each do |ref|
          entry = safe_read_entry(ref)
          next unless entry && entry['state'] == 'pending'

          begin
            charge(layers_from_entry(entry), entry)
            ledger.write(entry)
            settled += 1
          rescue StandardError
            remaining << ref
          end
        end
        unindex_all(remaining)
        settled
      end

      def pending_entries
        safe_refs.map do |ref|
          entry = safe_read_entry(ref)
          entry if entry && entry['state'] == 'pending'
        end.compact
      end

      private

      def safe_read_entry(ref)
        ledger.read(name, ref)
      rescue StandardError
        nil
      end

      # Distinguishes "no such attempt" from "the ledger could not be read",
      # because in the second case charging a fresh attempt could double count.
      def lookup_entry(ref)
        { entry: ledger.read(name, ref), unavailable: false }
      rescue StandardError
        { entry: nil, unavailable: true }
      end

      def safe_refs
        ledger.refs(name)
      rescue StandardError
        []
      end

      def unindex_all(refs)
        ledger.replace_index(name, refs)
      rescue StandardError
        nil
      end

      def build_layer_specs(spec)
        unless spec.is_a?(Array) && spec.length >= 2
          raise ArgumentError, 'layers must be an array of at least two layer definitions'
        end

        specs = spec.map do |layer|
          layer = layer.dup
          unless layer[:name] && layer[:scope] && layer[:limit] && (layer[:period] || @period)
            raise ArgumentError, 'each layer needs name, scope, limit and period'
          end

          Layer.new(
            layer[:name].to_s,
            layer[:scope].to_s,
            layer[:limit],
            layer[:period] || @period,
            layer[:discriminator],
            layer[:store] || :primary
          ).freeze
        end

        if specs.map { |s| [s.name, s.scope] }.uniq.length != specs.length
          raise ArgumentError, 'layer name and scope pairs must be unique'
        end

        specs
      end

      def layers_for(request)
        layers = []
        @layer_specs.each do |spec|
          discriminator = discriminator_for(request, spec)
          next if discriminator.nil?

          if Rack::Attack.throttle_discriminator_normalizer
            discriminator = Rack::Attack.throttle_discriminator_normalizer.call(discriminator)
          end
          next if discriminator.nil?

          layers << Layer.new(
            spec.name,
            spec.scope,
            resolve(spec.limit, request),
            resolve(spec.period, request),
            discriminator.to_s,
            spec.store
          )
        end
        layers
      end

      def discriminator_for(request, spec)
        if spec.discriminator
          resolve(spec.discriminator, request)
        elsif @block
          result = @block.call(request, spec)
          result.is_a?(Hash) ? result[spec.name] || result[spec.name.to_sym] : result
        end
      end

      def resolve(value, request)
        value.respond_to?(:call) ? value.call(request) : value
      end

      def token_for(request)
        token = request.env['HTTP_IDEMPOTENCY_KEY']
        token = request.env['HTTP_X_QUOTA_TOKEN'] if token.nil? || token.to_s.empty?
        return nil if token.nil? || token.to_s.empty?

        token.to_s
      end

      def ref_for(token, layers)
        Digest::SHA256.hexdigest("t:#{token}\u0000#{signature(layers)}")
      end

      def signature(layers)
        layers.map { |layer| [layer.name, layer.scope, layer.discriminator].join("\u0000") }.join("\u0001")
      end

      def new_entry(layers, ref, token)
        now = Time.now.to_i
        {
          'version' => 1,
          'throttle' => name,
          'ref' => ref,
          'token' => token,
          'state' => 'pending',
          'created_at' => now,
          'epoch_time' => now,
          'expires_at' => now + max_period(layers) + 61,
          'layers' => layers.map do |layer|
            {
              'name' => layer.name,
              'scope' => layer.scope,
              'discriminator' => layer.discriminator,
              'limit' => layer.limit,
              'period' => layer.period,
              'store' => layer.store.to_s,
              'state' => 'pending'
            }
          end
        }
      end

      def max_period(layers)
        layers.map { |layer| layer.period.to_i }.max.to_i
      end

      def continue_entry(request, layers, entry)
        begin
          charge(layers, entry)
        rescue StandardError => e
          return pending_response(request, layers, entry, e)
        end

        best_effort_receipt(entry)
        annotate(request, layers, entry)
        blocked = blocked_layers(entry)
        return false if blocked.empty?

        annotate_match(request, layers, entry, blocked_layer(layers, blocked.first))
        Rack::Attack.instrument(request)
        true
      end

      # Increments each layer at most once. A layer already recorded as
      # counted is skipped. A failed layer is reconciled first: if its counter
      # moved past the pre-increment baseline, the earlier increment did land
      # and must not be repeated.
      def charge(layers, entry)
        layers.each do |layer|
          recorded = recorded_layer(entry, layer)
          next if recorded && recorded['state'] == COUNTED

          recorded ||= add_layer_record(entry, layer)
          reconcile_or_charge(layer, recorded, entry)
        end

        entry['state'] = 'settled'
        entry['settled_at'] = Time.now.to_i
        entry.delete('error')
        entry.delete('error_message')
      end

      def add_layer_record(entry, layer)
        record = {
          'name' => layer.name,
          'scope' => layer.scope,
          'discriminator' => layer.discriminator,
          'limit' => layer.limit,
          'period' => layer.period,
          'store' => layer.store.to_s,
          'state' => 'pending'
        }
        entry['layers'] << record
        record
      end

      def reconcile_or_charge(layer, recorded, entry)
        epoch_time = entry['epoch_time'] || Time.now.to_i
        baseline = recorded.key?('baseline') ? recorded['baseline'].to_i : read_layer_count(layer, epoch_time).to_i
        if recorded.key?('baseline')
          current = read_layer_count(layer, epoch_time)
          if current && current.to_i > baseline
            recorded['state'] = COUNTED
            recorded['count'] = current.to_i
            recorded['epoch_time'] = epoch_time
            recorded.delete('error')
            ledger.write(entry)
            return
          end
          baseline = current.to_i if current
        end

        recorded['baseline'] = baseline
        recorded['state'] = 'counting'
        recorded.delete('error')
        ledger.write(entry)

        begin
          count = write_layer_count(layer, epoch_time)
        rescue StandardError => e
          recorded['state'] = FAILED
          recorded['error'] = e.class.name
          ledger.write(entry)
          raise
        end

        recorded['state'] = COUNTED
        recorded['count'] = count
        recorded['epoch_time'] = epoch_time
        recorded.delete('error')
        ledger.write(entry)
      end

      def read_layer_count(layer, epoch_time)
        cache_for(layer).read_count(layer.counter_key(name), layer.period, epoch_time)
      end

      def write_layer_count(layer, epoch_time)
        cache_for(layer).count(layer.counter_key(name), layer.period, epoch_time)
      end

      def cache_for(layer)
        store = layer.store
        return cache if store.nil? || store == :primary || store.to_s == 'primary'

        store.is_a?(Rack::Attack::Cache) ? store : Rack::Attack::Cache.new(store: store)
      end

      def best_effort_receipt(entry)
        if entry['token']
          ledger.create(entry, index: false)
          unindex(entry)
        else
          # Without a caller-supplied token there is no stable retry identity,
          # so a settled receipt would only add writes.
          ledger.delete(name, entry['ref'])
        end
      rescue StandardError
        nil
      end

      def unindex(entry)
        ledger.unindex(name, entry['ref'])
      rescue StandardError
        nil
      end

      def recorded_layer(entry, layer)
        entry['layers'].find do |recorded|
          recorded['name'] == layer.name && recorded['scope'] == layer.scope
        end
      end

      def layers_from_entry(entry)
        entry['layers'].map do |recorded|
          spec = @layer_specs.find do |candidate|
            candidate.name == recorded['name'] && candidate.scope == recorded['scope']
          end
          Layer.new(
            recorded['name'],
            recorded['scope'],
            recorded['limit'],
            recorded['period'],
            recorded['discriminator'],
            spec ? spec.store : :primary
          )
        end
      end

      def replay_settled(request, layers, entry)
        annotate(request, layers, entry)
        blocked = blocked_layers(entry)
        return false if blocked.empty?

        annotate_match(request, layers, entry, blocked_layer(layers, blocked.first))
        Rack::Attack.instrument(request)
        true
      end

      def pending_response(request, layers, entry, error)
        entry['state'] = 'pending'
        entry['error'] = error.class.name
        entry['error_message'] = error.message
        entry['updated_at'] = Time.now.to_i
        failing = layers.find do |layer|
          recorded = recorded_layer(entry, layer)
          recorded.nil? || recorded['state'] != COUNTED
        end
        entry['pending_layer'] = failing && failing.name
        begin
          ledger.create(entry, index: true)
        rescue StandardError
          nil
        end

        annotate(request, layers, entry)
        annotate_match(request, layers, entry, failing || layers.last)
        Rack::Attack.instrument(request)
        true
      end

      def blocked_layers(entry)
        entry['layers'].select do |layer|
          layer['state'] == COUNTED && layer['count'].to_i > layer['limit'].to_i
        end
      end

      def blocked_layer(layers, recorded)
        layers.find { |layer| layer.name == recorded['name'] && layer.scope == recorded['scope'] } || layers.last
      end

      def annotate(request, layers, entry)
        layer_data = layers.map do |layer|
          recorded = recorded_layer(entry, layer) || {}
          {
            name: layer.name,
            scope: layer.scope,
            discriminator: layer.discriminator,
            limit: layer.limit,
            period: layer.period,
            store: layer.store.to_s,
            state: recorded['state'],
            count: recorded['count'],
            remaining: recorded['count'].nil? ? nil : [layer.limit.to_i - recorded['count'].to_i, 0].max,
            retry_after: retry_after_for(layer, recorded, entry)
          }
        end

        blocked = blocked_layers(entry)
        data = {
          discriminator: layers.map(&:discriminator).join(','),
          count: entry['layers'].map { |l| l['count'] }.compact.max.to_i,
          period: layer_data.map { |l| l[:period].to_i }.max,
          limit: layer_data.map { |l| l[:limit].to_i }.min,
          epoch_time: entry['epoch_time'],
          layers: layer_data,
          state: entry['state'],
          pending_layer: entry['pending_layer'],
          retry_token: entry['token'],
          blocked: blocked.map { |l| l['name'] },
          wait: wait_range(layer_data)
        }
        (request.env['rack.attack.throttle_data'] ||= {})[name] = data
      end

      def annotate_match(request, layers, entry, layer)
        request.env['rack.attack.matched'] = name
        request.env['rack.attack.match_discriminator'] = layer.discriminator
        request.env['rack.attack.match_type'] = type
        request.env['rack.attack.match_data'] = request.env['rack.attack.throttle_data'][name]
        return unless entry['state'] == 'pending'

        request.env['rack.attack.pending'] = true
        request.env['rack.attack.pending_layer'] = layer.name
        request.env['rack.attack.pending_error'] = entry['error'] if entry['error']
      end

      def retry_after_for(layer, recorded, entry)
        epoch = recorded['epoch_time'] || entry['epoch_time'] || Time.now.to_i
        period = layer.period.to_i
        period.zero? ? 0 : period - (epoch % period)
      end

      def wait_range(layer_data)
        retry_values = layer_data.map { |layer| layer[:retry_after].to_i }
        {
          min: retry_values.min || 0,
          max: retry_values.max || 0,
          pending_layers: layer_data.reject { |layer| layer[:state] == COUNTED }.map { |layer| layer[:name] }
        }
      end
    end
  end
end
