# frozen_string_literal: true

require 'stringio'
require 'minitest/autorun'
require 'rack/cors'

module Rack
  class Cors
    # Two normal groups covering the SAME resource path with DIFFERENT methods,
    # split by origin gate in the same order the release batch ships.
    def self.method_split_batch(id: 'orders-method-split')
      Batch.build(id: id) do
        allow do
          origins 'https://shop.example.com', 'https://mobile.shop.example.com'
          resource '/api/orders',
                   methods: %i[get head],
                   headers: %w[content-type x-order-token],
                   expose: ['X-Order-Id'],
                   max_age: 600
        end
        allow do
          origins 'https://ops.example.com'
          resource '/api/orders',
                   methods: %i[post put patch delete],
                   headers: %w[content-type x-order-token x-request-id],
                   max_age: 120
        end
      end
    end

    SHOP_GET_PREFLIGHT = {
      method: 'OPTIONS', path: '/api/orders', origin: 'https://shop.example.com',
      preflight_method: 'GET', request_headers: 'content-type,x-order-token'
    }.freeze

    OPS_POST_PREFLIGHT = {
      method: 'OPTIONS', path: '/api/orders', origin: 'https://ops.example.com',
      preflight_method: 'POST', request_headers: 'content-type,x-order-token,x-request-id'
    }.freeze

    SHOP_POST_PREFLIGHT = {
      method: 'OPTIONS', path: '/api/orders', origin: 'https://shop.example.com',
      preflight_method: 'POST'
    }.freeze

    EVIL_GET_PREFLIGHT = {
      method: 'OPTIONS', path: '/api/orders', origin: 'https://evil.example.com',
      preflight_method: 'GET'
    }.freeze

    SHOP_BUSINESS_GET = {
      method: 'GET', path: '/api/orders', origin: 'https://shop.example.com'
    }.freeze

    OPS_BUSINESS_POST = {
      method: 'POST', path: '/api/orders', origin: 'https://ops.example.com'
    }.freeze
  end
end

describe Rack::Cors::Batch do
  it 'builds ordered groups and resources through the unchanged DSL' do
    batch = Rack::Cors::Batch.build(id: 'b1') do
      allow do
        origins 'https://shop.example.com'
        resource '/api/orders', methods: [:get, :head]
      end
      allow do
        origins 'https://ops.example.com'
        resource '/api/orders', methods: [:post]
      end
    end

    _(batch.groups.length).must_equal 2
    _(batch.groups[0].origin_specs).must_equal ['https://shop.example.com']
    _(batch.groups[0].resources.first.methods).must_equal %w[get head]
    _(batch.groups[1].resources.first.methods).must_equal %w[post]
  end

  it 'fingerprint is stable and binds content plus matching order' do
    read_first = Rack::Cors::method_split_batch(id: 'same')
    write_first = Rack::Cors::Batch.build(id: 'same') do
      allow do
        origins 'https://ops.example.com'
        resource '/api/orders', methods: %i[post put patch delete]
      end
      allow do
        origins 'https://shop.example.com', 'https://mobile.shop.example.com'
        resource '/api/orders', methods: %i[get head]
      end
    end
    changed_origin = Rack::Cors::Batch.build(id: 'same') do
      allow do
        origins 'https://shop2.example.com'
        resource '/api/orders', methods: %i[get head]
      end
      allow do
        origins 'https://ops.example.com'
        resource '/api/orders', methods: %i[post put patch delete]
      end
    end

    _(read_first.fingerprint).must_match(/\A[0-9a-f]{64}\z/)
    _(read_first.fingerprint).must_equal read_first.fingerprint
    _(read_first.token.length).must_equal 12
    _(read_first.fingerprint).wont_equal write_first.fingerprint
    _(read_first.fingerprint).wont_equal changed_origin.fingerprint
  end

  it 'supports wrapping already-built groups as the installed batch' do
    batch = Rack::Cors::method_split_batch
    wrapped = Rack::Cors::Batch.from_groups(batch.groups, id: 'installed')
    _(wrapped.groups).must_equal batch.groups
    _(wrapped.id).must_equal 'installed'
  end
end

describe Rack::Cors::Preview do
  let(:batch) { Rack::Cors::method_split_batch }

  def rendered_text(report)
    io = StringIO.new
    report.to_text(io)
    io.string
  end

  it 'explains the ordered group/origin walk that selects the write group for ops POST' do
    report = Rack::Cors::Preview.run(batch, Rack::Cors::OPS_POST_PREFLIGHT)

    _(report.preflight?).must_equal true
    _(report.hit?).must_equal true
    _(report.miss_reason).must_be_nil
    _(report.winner_group_index).must_equal 1
    _(report.winner_resource_index).must_equal 0

    verdicts = report.steps.map(&:verdict)
    _(verdicts).must_include :origin_mismatch
    _(verdicts).must_include :origin_matched
    _(verdicts).must_include :resource_match
    _(verdicts).must_include :winner
    _(report.steps.map(&:order)).must_equal (1..report.steps.length).to_a

    headers = report.cors_headers
    _(headers['access-control-allow-origin']).must_equal 'https://ops.example.com'
    _(headers['access-control-allow-methods']).must_equal 'POST, PUT, PATCH, DELETE'
    _(headers['access-control-max-age']).must_equal '120'

    text = rendered_text(report)
    _(text).must_include '实际匹配顺序'
    _(text).must_include '第 1 组'
    _(text).must_include '第 2 组'
    _(text).must_include '来源不匹配'
    _(text).must_include '生效规则'
  end

  it 'explains why shop POST is denied by the first matching read rule instead of the write group' do
    report = Rack::Cors::Preview.run(batch, Rack::Cors::SHOP_POST_PREFLIGHT)

    _(report.hit?).must_equal false
    _(report.miss_reason).must_equal 'deny-method'
    _(report.winner_group_index).must_equal 0
    _(report.winner_resource_index).must_equal 0
    _(report.cors_headers).must_be_empty

    text = rendered_text(report)
    _(text).must_include 'deny-method'
    _(text).must_include '首个命中规则'
  end

  it 'reports no-origin when no group accepts the origin' do
    report = Rack::Cors::Preview.run(batch, Rack::Cors::EVIL_GET_PREFLIGHT)
    _(report.hit?).must_equal false
    _(report.miss_reason).must_equal 'no-origin'
    _(report.winner?).must_equal false
  end

  it 'predicts CORS headers for ordinary business requests' do
    shop = Rack::Cors::Preview.run(batch, Rack::Cors::SHOP_BUSINESS_GET)
    ops = Rack::Cors::Preview.run(batch, Rack::Cors::OPS_BUSINESS_POST)

    _(shop.preflight?).must_equal false
    _(shop.hit?).must_equal true
    _(shop.cors_headers['access-control-allow-origin']).must_equal 'https://shop.example.com'
    _(shop.cors_headers['access-control-allow-methods']).must_equal 'GET, HEAD'

    _(ops.hit?).must_equal true
    _(ops.cors_headers['access-control-allow-origin']).must_equal 'https://ops.example.com'
    _(ops.cors_headers['access-control-allow-methods']).must_equal 'POST, PUT, PATCH, DELETE'
  end

  it 'uses one env constructor for descriptors and raw Rack env' do
    env = Rack::Cors::Preview.env_for(Rack::Cors::OPS_POST_PREFLIGHT)
    _(env['REQUEST_METHOD']).must_equal 'OPTIONS'
    _(env['PATH_INFO']).must_equal '/api/orders'
    _(env['HTTP_ORIGIN']).must_equal 'https://ops.example.com'
    _(env['HTTP_ACCESS_CONTROL_REQUEST_METHOD']).must_equal 'POST'

    replayed = Rack::Cors::Preview.env_for(env)
    _(replayed['REQUEST_METHOD']).must_equal env['REQUEST_METHOD']
    _(replayed['HTTP_ORIGIN']).must_equal env['HTTP_ORIGIN']
  end

  it 'serializes a structured report for tooling' do
    report = Rack::Cors::Preview.run(batch, Rack::Cors::OPS_POST_PREFLIGHT)
    hash = report.to_h
    _(hash[:batch_fingerprint]).must_equal batch.fingerprint
    _(hash[:winner][:group_index]).must_equal 1
    _(hash[:steps].length).must_equal report.steps.length
  end
end

describe Rack::Cors::ReleaseManager do
  let(:business_app) { ->(_env) { [200, { 'content-type' => 'application/json' }, ['ok']] } }
  let(:installed) do
    Rack::Cors::Batch.build(id: 'prod-v1') do
      allow do
        origins 'https://shop.example.com'
        resource '/api/orders',
                 methods: %i[get head],
                 headers: %w[content-type x-order-token]
      end
    end
  end

  def build_stack(active = installed)
    config = Rack::Cors::Configuration.new(active.groups, version: 1)
    cors = Rack::Cors.new(business_app, configuration: config)
    manager = Rack::Cors::ReleaseManager.new(config, active: active)
    [cors, config, manager]
  end

  def live_result(cors, descriptor)
    env = Rack::Cors::Preview.env_for(descriptor)
    status, headers, _body = cors.call(env)
    [status, headers, env[Rack::Cors::ENV_KEY]]
  end

  it 'keeps the installed configuration serving while a candidate is only staged' do
    cors, config, manager = build_stack

    manager.stage(id: 'candidate-v2-dsl') do
      allow do
        origins 'https://ops.example.com'
        resource '/api/orders', methods: %i[post]
      end
    end

    _(manager.candidate.id).must_equal 'candidate-v2-dsl'
    _(config.version).must_equal 1
    _(manager.active.id).must_equal 'prod-v1'

    _status, headers, result = live_result(cors, Rack::Cors::OPS_POST_PREFLIGHT)
    _(result.miss_reason).must_equal 'no-origin'
    _(headers['access-control-allow-origin']).must_be_nil
  end

  it 'previews the staged candidate and binds every report to its fingerprint' do
    _cors, _config, manager = build_stack
    batch = manager.stage(id: 'v2') do
      allow do
        origins 'https://shop.example.com'
        resource '/api/orders', methods: %i[get head]
      end
      allow do
        origins 'https://ops.example.com'
        resource '/api/orders', methods: %i[post put patch delete]
      end
    end

    reports = manager.preview([
      Rack::Cors::SHOP_GET_PREFLIGHT,
      Rack::Cors::OPS_POST_PREFLIGHT,
      Rack::Cors::SHOP_POST_PREFLIGHT
    ])

    _(reports.length).must_equal 3
    _(reports.all? { |report| report.batch.fingerprint == batch.fingerprint }).must_equal true
    _(manager.preview_one(Rack::Cors::EVIL_GET_PREFLIGHT).miss_reason).must_equal 'no-origin'
  end

  it 'approves the exact previewed fingerprint and atomically activates both groups' do
    cors, config, manager = build_stack
    batch = manager.stage(id: 'orders-split') do
      allow do
        origins 'https://shop.example.com', 'https://mobile.shop.example.com'
        resource '/api/orders',
                 methods: %i[get head],
                 headers: %w[content-type x-order-token]
      end
      allow do
        origins 'https://ops.example.com'
        resource '/api/orders',
                 methods: %i[post put patch delete],
                 headers: %w[content-type x-order-token x-request-id]
      end
    end

    activation = manager.approve!(fingerprint: batch.fingerprint, actor: 'operator')

    _(activation.revision).must_equal 2
    _(activation.groups_count).must_equal 2
    _(config.version).must_equal 2
    _(config.groups.length).must_equal 2
    _(manager.active.id).must_equal 'orders-split'
    _(manager.candidate).must_be_nil

    _status, ops_headers, ops_result = live_result(cors, Rack::Cors::OPS_POST_PREFLIGHT)
    _(ops_result.hit?).must_equal true
    _(ops_headers['access-control-allow-origin']).must_equal 'https://ops.example.com'

    _status, shop_headers, shop_result = live_result(cors, Rack::Cors::SHOP_GET_PREFLIGHT)
    _(shop_result.hit?).must_equal true
    _(shop_headers['access-control-allow-origin']).must_equal 'https://shop.example.com'
  end

  it 'treats an explicit approve call without token as the active confirmation' do
    cors, config, manager = build_stack
    manager.stage(id: 'simple') do
      allow do
        origins 'https://shop.example.com'
        resource '/api/orders', methods: %i[get]
      end
    end

    manager.approve!(actor: 'operator')

    _(config.version).must_equal 2
    _(manager.active.id).must_equal 'simple'
    _status, headers, result = live_result(cors, Rack::Cors::SHOP_BUSINESS_GET)
    _(result.hit?).must_equal true
    _(headers['access-control-allow-origin']).must_equal 'https://shop.example.com'
  end

  it 'rejects a candidate and leaves the installed configuration in service' do
    cors, config, manager = build_stack

    manager.stage(id: 'risky-wildcard') do
      allow do
        origins '*'
        resource '/api/orders', methods: :any
      end
    end
    rejection = manager.reject!(actor: 'operator', reason: 'too broad')

    _(rejection.batch_id).must_equal 'risky-wildcard'
    _(rejection.active_revision).must_equal 1
    _(config.version).must_equal 1
    _(manager.active.id).must_equal 'prod-v1'
    _(manager.candidate).must_be_nil

    _status, attack_headers, attack_result = live_result(cors, Rack::Cors::EVIL_GET_PREFLIGHT)
    _(attack_result.miss_reason).must_equal 'no-origin'
    _(attack_headers['access-control-allow-origin']).must_be_nil

    _status, shop_headers, shop_result = live_result(cors, Rack::Cors::SHOP_GET_PREFLIGHT)
    _(shop_result.hit?).must_equal true
    _(shop_headers['access-control-allow-origin']).must_equal 'https://shop.example.com'
  end

  it 'binds approval to the previewed version and rejects a mismatched token' do
    _cors, config, manager = build_stack
    manager.stage(id: 'versioned') do
      allow do
        origins 'https://shop.example.com'
        resource '/api/orders', methods: %i[get]
      end
    end

    error = assert_raises(Rack::Cors::ConfirmationMismatch) do
      manager.approve!(fingerprint: '0' * 64, actor: 'operator')
    end
    _(error.message).must_include '不一致'
    _(manager.candidate.id).must_equal 'versioned'
    _(config.version).must_equal 1

    activation = manager.approve!(token: manager.candidate.token, actor: 'operator')
    _(activation.revision).must_equal 2
    _(config.version).must_equal 2
  end

  it 'raises NoCandidateError for approve, reject and preview without a staged batch' do
    _cors, _config, manager = build_stack
    assert_raises(Rack::Cors::NoCandidateError) { manager.approve! }
    assert_raises(Rack::Cors::NoCandidateError) { manager.reject! }
    assert_raises(Rack::Cors::NoCandidateError) { manager.preview(Rack::Cors::SHOP_GET_PREFLIGHT) }
  end

  it 'makes preview predictions identical to post-approval live responses for every probe' do
    cors, _config, manager = build_stack
    batch = manager.stage(id: 'orders-split') do
      allow do
        origins 'https://shop.example.com', 'https://mobile.shop.example.com'
        resource '/api/orders', methods: %i[get head],
                                headers: %w[content-type x-order-token], max_age: 600
      end
      allow do
        origins 'https://ops.example.com'
        resource '/api/orders', methods: %i[post put patch delete],
                                headers: %w[content-type x-order-token x-request-id], max_age: 120
      end
    end

    probes = [
      Rack::Cors::SHOP_GET_PREFLIGHT,
      Rack::Cors::OPS_POST_PREFLIGHT,
      Rack::Cors::SHOP_POST_PREFLIGHT,
      Rack::Cors::EVIL_GET_PREFLIGHT,
      Rack::Cors::SHOP_BUSINESS_GET,
      Rack::Cors::OPS_BUSINESS_POST
    ]
    reports = manager.preview(probes)
    manager.approve!(fingerprint: batch.fingerprint)

    probes.each_with_index do |descriptor, index|
      report = reports[index]
      status, headers, result = live_result(cors, descriptor)

      _(result.hit?).must_equal report.hit?
      _(result.preflight?).must_equal report.preflight?
      if report.miss_reason.nil?
        _(result.miss_reason).must_be_nil
      else
        _(result.miss_reason).must_equal report.miss_reason
      end
      report.cors_headers.each do |key, expected|
        _(headers[key].to_s).must_equal expected.to_s
      end
      _(status).must_equal report.prediction.status
    end
  end

  it 'can be bound to a legacy middleware configured with the DSL block' do
    cors = Rack::Cors.new(business_app) do
      allow do
        origins 'https://legacy.example.com'
        resource '/legacy', methods: %i[get]
      end
    end

    manager = Rack::Cors::ReleaseManager.for(cors)
    _(manager.configuration).must_equal cors.configuration
    _(manager.active.groups.length).must_equal 1
    _(manager.active.groups.first.resources.first.path).must_equal '/legacy'

    _status, headers, result = live_result(cors,
                                           method: 'GET', path: '/legacy', origin: 'https://legacy.example.com')
    _(result.hit?).must_equal true
    _(headers['access-control-allow-origin']).must_equal 'https://legacy.example.com'
  end
end
