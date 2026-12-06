require_relative '../common'
require 'net/ssh'
require 'net/ssh/proxy/jump'
require 'net/ssh/proxy/http'
require 'tempfile'

module NetSSH
  class TestRouteApproval < NetSSHTest
    def setup
      @previous_default_configuration = Net::SSH.default_configuration
    end

    def teardown
      Net::SSH.default_configuration = @previous_default_configuration
    end

    def with_ssh_config(content)
      Tempfile.create('route_approval_config') do |file|
        file.write(content)
        file.close
        yield file.path
      end
    end

    def stub_authentication_and_connection
      authentication_session = mock('authentication_session')
      authentication_session.stubs(:authenticate).returns(true)
      Net::SSH::Authentication::Session.stubs(:new).returns(authentication_session)
      Net::SSH::Connection::Session.stubs(:new).returns(mock('connection_session'))
    end

    def expect_transport_session_capture
      options_seen = []
      Net::SSH::Transport::Session.expects(:new)
                                  .with { |_host, options| options_seen << options; true }
                                  .returns(mock('transport_session'))
      options_seen
    end

    class RecordingProxy
      attr_reader :opens

      def initialize
        @opens = 0
      end

      def open(_host, _port, _options = nil)
        @opens += 1
        raise 'recording proxy should not open for an unapproved route'
      end
    end

    # --- Route resolution ----------------------------------------------------

    def test_direct_route_has_no_jumps
      route = Net::SSH::Route.resolve('internal.example', 'deploy', {})

      assert route.direct?
      assert_empty route.jumps
      assert_equal :direct, route.source
      assert_equal 'internal.example', route.host
      assert_equal 22, route.port
      assert_equal 'deploy', route.user
    end

    def test_route_uses_host_name_and_port_from_merged_options
      route = Net::SSH::Route.resolve('alias-name', 'deploy',
                                      host_name: '10.0.0.10', port: 2200)

      assert_equal '10.0.0.10', route.host
      assert_equal 2200, route.port
      assert_equal 'alias-name', route.original_host
    end

    def test_config_style_jump_chain_is_decoded_with_each_hop_endpoint
      proxy = Net::SSH::Proxy::Jump.new('ops@jump.internal:2201')
      route = Net::SSH::Route.resolve('10.0.0.10', 'deploy', port: 2200, proxy: proxy)

      assert route.proxied?
      assert_equal :jump, route.source
      assert_equal 1, route.jumps.size
      hop = route.jumps.first
      assert_equal :jump, hop.kind
      assert_equal 'ops', hop.user
      assert_equal 'jump.internal', hop.host
      assert_equal 2201, hop.port
    end

    def test_two_aliases_to_same_target_with_different_jump_ports_are_distinct
      route_a = Net::SSH::Route.resolve('10.0.0.10', 'deploy', port: 2200,
                                      proxy: Net::SSH::Proxy::Jump.new('ops@jump.internal:2201'))
      route_b = Net::SSH::Route.resolve('10.0.0.10', 'deploy', port: 2200,
                                      proxy: Net::SSH::Proxy::Jump.new('ops@jump.internal:2202'))

      assert_equal route_a.target, route_b.target
      refute_equal route_a.canonical_key, route_b.canonical_key
      assert_equal 2201, route_a.jumps.first.port
      assert_equal 2202, route_b.jumps.first.port
    end

    def test_program_passed_http_proxy_is_a_structured_hop
      proxy = Net::SSH::Proxy::HTTP.new('proxy.corp', 8080, user: 'pxuser')
      route = Net::SSH::Route.resolve('target.internal', 'deploy', proxy: proxy)

      assert_equal :http, route.source
      hop = route.jumps.first
      assert_equal 'proxy.corp', hop.host
      assert_equal 8080, hop.port
      assert_equal 'pxuser', hop.user
    end

    def test_plain_command_proxy_is_represented_as_a_template_hop
      proxy = Net::SSH::Proxy::Command.new('nc %h %p')
      route = Net::SSH::Route.resolve('target.internal', 'deploy', proxy: proxy)

      assert_equal :command, route.source
      assert_equal 'nc %h %p', route.jumps.first.template
    end

    # --- RouteApproval matching ---------------------------------------------

    def test_registry_matches_full_tuple_including_ordered_jump_ports
      approval = Net::SSH::RouteApproval.new([
        { user: 'deploy', host: '10.0.0.10', port: 2200,
          jumps: [{ user: 'ops', host: 'jump.internal', port: 2201 }] },
        { user: 'deploy', host: '10.0.0.10', port: 2200,
          jumps: [{ user: 'ops', host: 'jump.internal', port: 2202 }] }
      ])

      route_2201 = Net::SSH::Route.resolve('10.0.0.10', 'deploy', port: 2200,
                                          proxy: Net::SSH::Proxy::Jump.new('ops@jump.internal:2201'))
      route_2202 = Net::SSH::Route.resolve('10.0.0.10', 'deploy', port: 2200,
                                          proxy: Net::SSH::Proxy::Jump.new('ops@jump.internal:2202'))
      route_2203 = Net::SSH::Route.resolve('10.0.0.10', 'deploy', port: 2200,
                                          proxy: Net::SSH::Proxy::Jump.new('ops@jump.internal:2203'))

      assert approval.approved?(route_2201)
      assert approval.approved?(route_2202)
      refute approval.approved?(route_2203)
    end

    def test_empty_registry_fails_closed
      route = Net::SSH::Route.resolve('h', 'u', {})
      refute Net::SSH::RouteApproval.new([]).approved?(route)
      error = assert_raises(Net::SSH::RouteNotApproved) do
        Net::SSH::RouteApproval.new([]).check!(route)
      end
      assert_same route, error.route
      assert_match(/SSH route not approved/, error.message)
    end

    def test_registry_accepts_prepared_route_objects_and_callables
      prepared = Net::SSH::Route.resolve('h', 'u', {})
      registry = Net::SSH::RouteApproval.new([prepared])
      assert registry.approved?(prepared)
      assert registry.call(prepared)

      callable = ->(route) { route.user == 'u' }
      assert Net::SSH::RouteApproval.coerce(callable).call(prepared)
      assert_raises(ArgumentError) { Net::SSH::RouteApproval.coerce('not-an-approval') }
    end

    def test_hash_rule_without_jumps_leaves_hops_unconstrained_but_dimensions_still_match
      approval = Net::SSH::RouteApproval.new([{ user: 'deploy', host: 'internal.example' }])
      direct = Net::SSH::Route.resolve('internal.example', 'deploy', {})
      proxied = Net::SSH::Route.resolve('internal.example', 'deploy',
                                       proxy: Net::SSH::Proxy::Jump.new('ops@jump:2201'))
      assert approval.approved?(direct)
      assert approval.approved?(proxied)
    end

    # --- Net::SSH.start integration -----------------------------------------

    def test_start_with_approved_registry_uses_resolved_route_and_strips_gate_options
      stub_authentication_and_connection
      options_seen = expect_transport_session_capture

      approval = Net::SSH::RouteApproval.new([
        { user: 'deploy', host: '10.0.0.10', port: 2200,
          jumps: [{ user: 'ops', host: 'jump.internal', port: 2201 }] }
      ])

      with_ssh_config(<<~CONFIG) do |path|
        Host svc-a
          HostName 10.0.0.10
          User deploy
          Port 2200
          ProxyJump ops@jump.internal:2201
      CONFIG
        Net::SSH.start('svc-a', 'deploy', config: path, route_approval: approval)
      end

      captured = options_seen.first
      assert_equal '10.0.0.10', captured[:host_name]
      assert_equal 2200, captured[:port]
      assert_equal 'ops@jump.internal:2201', captured[:proxy].jump_proxies
      refute captured.key?(:route_approval)
      refute captured.key?(:approved_routes)
      refute captured.key?(:route)
    end

    def test_start_with_approved_routes_array_shorthand
      stub_authentication_and_connection
      expect_transport_session_capture

      Net::SSH.start('direct.internal', 'deploy', config: false,
                    approved_routes: [{ user: 'deploy', host: 'direct.internal' }])
    end

    def test_unapproved_route_raises_before_transport_or_proxy_open
      Net::SSH::Transport::Session.expects(:new).never
      proxy = RecordingProxy.new
      registry = Net::SSH::RouteApproval.new([{ user: 'deploy', host: 'allowed.example' }])

      error = assert_raises(Net::SSH::RouteNotApproved) do
        Net::SSH.start('denied.example', 'deploy', config: false,
                      proxy: proxy, route_approval: registry)
      end

      assert_equal 'denied.example', error.route.host
      assert_equal 0, proxy.opens
    end

    def test_callable_approval_false_raises_route_not_approved_before_transport
      Net::SSH::Transport::Session.expects(:new).never

      assert_raises(Net::SSH::RouteNotApproved) do
        Net::SSH.start('denied.example', 'deploy', config: false,
                      route_approval: ->(_route) { false })
      end
    end

    def test_invalid_approval_shape_raises_argument_error_after_resolution
      assert_raises(ArgumentError) do
        Net::SSH.start('host', 'user', config: false, route_approval: 42)
      end
    end

    def test_host_key_handshake_failure_on_approved_route_is_not_route_not_approved
      approval = ->(_route) { true }
      Net::SSH::Transport::Session.expects(:new)
                                  .raises(Net::SSH::HostKeyUnknown.new('fingerprint unknown'))

      error = assert_raises(Net::SSH::HostKeyUnknown) do
        Net::SSH.start('host', 'user', config: false, route_approval: approval)
      end
      refute_kind_of Net::SSH::RouteNotApproved, error
    end

    def test_proxy_handshake_failure_on_approved_route_propagates_as_proxy_error
      proxy = Class.new do
        def open(_host, _port, _options = nil)
          raise Net::SSH::Proxy::ConnectError, 'connection refused'
        end
      end.new
      route = Net::SSH::Route.resolve('dead.example', 'deploy', config: false, proxy: proxy)
      approval = Net::SSH::RouteApproval.new([route])

      error = assert_raises(Net::SSH::Proxy::ConnectError) do
        Net::SSH.start('dead.example', 'deploy', config: false,
                      proxy: proxy, route_approval: approval)
      end
      refute_kind_of Net::SSH::RouteNotApproved, error
      assert_match(/connection refused/, error.message)
    end

    def test_start_without_approval_keeps_original_path
      stub_authentication_and_connection
      Net::SSH::Transport::Session.expects(:new).once.returns(mock('transport_session'))

      Net::SSH.start('localhost', 'testuser', config: false)
    end

    def test_prepare_then_config_change_pins_approved_proxy_snapshot
      stub_authentication_and_connection
      captured = nil
      Net::SSH::Transport::Session.expects(:new)
                                  .with { |_host, options| captured = options }
                                  .returns(mock('transport_session'))

      with_ssh_config(<<~CONFIG) do |path|
        Host svc-a
          HostName 10.0.0.10
          User deploy
          Port 2200
          ProxyJump ops@jump.internal:2201
      CONFIG
        prepared = Net::SSH.prepare_route('svc-a', 'deploy', config: path)
        registry = Net::SSH::RouteApproval.new([prepared])
        registry.check!(prepared)
        original_proxy = prepared.proxy

        File.write(path, <<~CHANGED)
          Host svc-a
            HostName 10.0.0.10
            User deploy
            Port 2200
            ProxyJump ops@jump.internal:2202
        CHANGED

        changed = Net::SSH.prepare_route('svc-a', 'deploy', config: path)
        assert_equal 2202, changed.jumps.first.port
        refute registry.approved?(changed)

        Net::SSH.start('svc-a', 'deploy', route: prepared, route_approval: registry)

        assert_same original_proxy, captured[:proxy]
        assert_equal 'ops@jump.internal:2201', captured[:proxy].jump_proxies
        refute captured.key?(:route)
      end
    end

    def test_prepare_route_runs_approval_immediately
      with_ssh_config("Host svc-a\n  ProxyJump ops@jump:2201\n") do |path|
        approval = Net::SSH::RouteApproval.new([])
        assert_raises(Net::SSH::RouteNotApproved) do
          Net::SSH.prepare_route('svc-a', 'deploy', config: path, route_approval: approval)
        end
      end
    end

    def test_approval_can_be_supplied_by_default_configuration_hook
      stub_authentication_and_connection
      options_seen = expect_transport_session_capture
      registry = Net::SSH::RouteApproval.new([{ user: 'testuser', host: 'localhost' }])
      Net::SSH.default_configuration = ->(_host, _ssh_config) { { route_approval: registry } }

      Net::SSH.start('localhost', 'testuser', config: false)

      # Reaching Transport::Session means the hook-supplied registry approved
      # the resolved direct route; the gate control is then stripped before
      # the transport receives its options.
      assert_equal 1, options_seen.size
      refute options_seen.first.key?(:route_approval)
    end
  end
end
