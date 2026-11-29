# frozen_string_literal: true

require_relative 'spec_helper'
require_relative 'support/layered_store'
require_relative 'support/freeze_time_helper'

describe 'Rack::Attack.layered_throttle' do
  before do
    @period = 60
    @store = FaultInjectingStore.new
    Rack::Attack.cache.store = @store
    Rack::Attack.layered_throttle('logins', period: @period, layers: [
      { name: 'organization', scope: 'org', limit: 2 },
      { name: 'public', scope: 'public', limit: 2 }
    ]) do |req, layer|
      layer.name == 'organization' ? req.env['HTTP_X_ORG'] : req.ip
    end
  end

  def counter(name, scope, discriminator)
    counter_at(Time.now.to_i, name, scope, discriminator)
  end

  def counter_at(time, name, scope, discriminator)
    bucket = time.to_i / @period
    @store.raw("rack::attack:#{bucket}:logins/#{name}:#{scope}:#{discriminator}")
  end

  def public_counter(scope, discriminator)
    bucket = Time.now.to_i / @period
    @public_store.raw("rack::attack:#{bucket}:logins/public:#{scope}:#{discriminator}")
  end

  it 'charges both layers once for an ordinary request' do
    within_same_period do
      post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'
    end

    _(last_response.status).must_equal 200
    _(counter('organization', 'org', 'acme')).must_equal 1
    _(counter('public', 'public', '10.0.0.1')).must_equal 1
  end

  describe 'when the second layer store fails' do
    before do
      @store.fail_key!('logins/public')
    end

    it 'returns 503 with a retry token and wait range' do
      within_same_period do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'
      end

      _(last_response.status).must_equal 503
      wait = 60 - (Time.now.to_i % 60)
      _(last_response.headers['retry-after']).must_equal wait.to_s
      _(last_response.headers['x-quota-wait-min']).must_equal wait.to_s
      _(last_response.headers['x-quota-wait-max']).must_equal wait.to_s
      _(last_response.headers['x-quota-retry-token']).wont_be_empty
    end

    it 'charges only the organization layer and leaves the request pending' do
      within_same_period do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'
      end

      _(counter('organization', 'org', 'acme')).must_equal 1
      _(counter('public', 'public', '10.0.0.1')).must_be_nil

      pending = Rack::Attack.layered_throttles['logins'].pending_entries
      _(pending.length).must_equal 1
      _(pending.first['state']).must_equal 'pending'
      _(pending.first['pending_layer']).must_equal 'public'
    end

    it 'does not double charge the organization layer when the client retries the token' do
      token = nil
      within_same_period do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'
        token = last_response.headers['x-quota-retry-token']
      end

      @store.heal!

      within_same_period do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme',
                           'HTTP_IDEMPOTENCY_KEY' => token
      end

      _(last_response.status).must_equal 200
      _(counter('organization', 'org', 'acme')).must_equal 1
      _(counter('public', 'public', '10.0.0.1')).must_equal 1
      _(Rack::Attack.layered_throttles['logins'].pending_entries).must_be_empty
    end

    it 'settles with the original period window after the period rolls over' do
      token = nil
      Timecop.freeze(Time.at(0)) do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'
        token = last_response.headers['x-quota-retry-token']
      end

      @store.heal!

      Timecop.freeze(Time.at(120)) do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme',
                           'HTTP_IDEMPOTENCY_KEY' => token
        _(last_response.status).must_equal 200
        _(last_response.headers['x-quota-retry-token']).must_be_nil
      end

      # Both layers were charged once in the original window, not the new one.
      charges = @store.increments.select { |key, _| key.include?('logins/') }
      _(charges).must_equal(
        'rack::attack:0:logins/organization:org:acme' => 1,
        'rack::attack:0:logins/public:public:10.0.0.1' => 1
      )
    end

    it 'does not charge a different tenant while one request is pending' do
      within_same_period do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'
      end

      within_same_period do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.9', 'HTTP_X_ORG' => 'globex'
      end

      _(last_response.status).must_equal 503
      _(counter('organization', 'org', 'globex')).must_equal 1
      _(counter('public', 'public', '10.0.0.9')).must_be_nil
      _(counter('organization', 'org', 'acme')).must_equal 1
    end
  end

  describe 'with a separate store per layer' do
    before do
      @public_store = FaultInjectingStore.new
      Rack::Attack.layered_throttle('logins', period: @period, layers: [
        { name: 'organization', scope: 'org', limit: 2 },
        { name: 'public', scope: 'public', limit: 2, store: @public_store }
      ]) do |req, layer|
        layer.name == 'organization' ? req.env['HTTP_X_ORG'] : req.ip
      end
    end

    it 'writes each layer to its own store' do
      within_same_period do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'
      end

      _(last_response.status).must_equal 200
      _(counter('organization', 'org', 'acme')).must_equal 1
      _(public_counter('public', '10.0.0.1')).must_equal 1
    end

    it 'keeps the first store charge and settles the second after recovery' do
      @public_store.fail_key!('logins/public')

      within_same_period do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'
      end

      _(last_response.status).must_equal 503
      _(counter('organization', 'org', 'acme')).must_equal 1
      _(public_counter('public', '10.0.0.1')).must_be_nil

      @public_store.heal!
      settled = within_same_period { Rack::Attack.settle_pending_quotas! }

      _(settled).must_equal 1
      _(counter('organization', 'org', 'acme')).must_equal 1
      _(public_counter('public', '10.0.0.1')).must_equal 1
    end
  end

  describe 'limits and receipts' do
    it 'reports each layer in the throttle data' do
      within_same_period do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'
      end

      data = last_request.env['rack.attack.throttle_data']['logins']
      _(data[:state]).must_equal 'settled'
      _(data[:layers].map { |layer| layer[:name] }).must_equal %w[organization public]
      _(data[:layers].map { |layer| layer[:count] }).must_equal [1, 1]
      _(data[:layers].map { |layer| layer[:remaining] }).must_equal [1, 1]
      _(data[:wait][:pending_layers]).must_be_empty
    end

    it 'throttles when the organization layer alone is exhausted' do
      Rack::Attack.layered_throttle('logins', period: @period, layers: [
        { name: 'organization', scope: 'org', limit: 2 },
        { name: 'public', scope: 'public', limit: 10 }
      ]) do |req, layer|
        layer.name == 'organization' ? req.env['HTTP_X_ORG'] : req.ip
      end

      within_same_period do
        3.times { post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme' }
      end

      _(last_response.status).must_equal 429
      _(last_request.env['rack.attack.match_data'][:blocked]).must_equal ['organization']
      _(counter('organization', 'org', 'acme')).must_equal 3
      _(counter('public', 'public', '10.0.0.1')).must_equal 3
    end

    it 'does not let one tenant exhaust another tenant' do
      within_same_period do
        3.times { post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme' }
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.2', 'HTTP_X_ORG' => 'globex'
      end

      _(last_response.status).must_equal 200
      _(counter('organization', 'org', 'globex')).must_equal 1
    end
  end

  describe 'without an idempotency token' do
    it 'charges each distinct request normally' do
      within_same_period do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'
      end

      _(last_response.status).must_equal 200
      _(counter('organization', 'org', 'acme')).must_equal 2
      _(counter('public', 'public', '10.0.0.1')).must_equal 2
    end
  end

  describe 'after the failing store recovers' do
    it 'settles the missing layer internally without the caller retrying' do
      # Pin the period so the settlement lands in the same counter bucket as
      # the original request even though the failing store delayed it.
      @store.fail_key!('logins/public')
      Timecop.freeze do
        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'
        _(last_response.status).must_equal 503

        @store.heal!

        settled = Rack::Attack.settle_pending_quotas!

        _(settled).must_equal 1
        _(counter('organization', 'org', 'acme')).must_equal 1
        _(counter('public', 'public', '10.0.0.1')).must_equal 1

        post '/login', {}, 'REMOTE_ADDR' => '10.0.0.1', 'HTTP_X_ORG' => 'acme'

        _(last_response.status).must_equal 200
        _(counter('organization', 'org', 'acme')).must_equal 2
        _(counter('public', 'public', '10.0.0.1')).must_equal 2
      end
    end
  end
end
