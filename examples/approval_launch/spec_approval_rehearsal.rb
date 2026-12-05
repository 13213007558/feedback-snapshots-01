# frozen_string_literal: true

# Self-contained spec for the approval-policy rehearsal. It deliberately uses
# plain minitest (no repo test/helper.rb dependency on minitest-global_expectations)
# so it runs under the minimal .feedback Ruby environment as well.
#
# Run:
#   ruby examples/approval_launch/spec_approval_rehearsal.rb
#   sh .feedback/ruby-env.sh ruby examples/approval_launch/spec_approval_rehearsal.rb

require 'minitest/autorun'
require 'minitest/spec'

require_relative 'approval_rehearsal'

describe ApprovalRehearsal do
  let(:result) { ApprovalRehearsal.run! }

  it 'runs the complete rehearsal and reports overall pass' do
    result = ApprovalRehearsal.run!
    report = result[:report]
    assert_equal 5, result[:results].size
    assert_includes report, 'OVERALL: PASS'
    assert_includes report, '1. valid approval (explicit handler + v1 config)'
    assert_includes report, '2. replaced config needs re-review (v2 marker)'
    assert_includes report, '3. default candidate not on approval list (RACKUP_HANDLER)'
    assert_includes report, '4. policy disabled (original behavior still works)'
    assert_includes report, '5. default candidate approved via RACKUP_HANDLER'
  end

  it 'records zero socket construction or bind calls' do
    assert_equal [], result[:socket_calls]
  end

  it 'starts the valid explicit-approved drill with the full callback order' do
    drill = result[:results].find { |r| r[:name].start_with?('1.') }
    assert_equal :started, drill[:outcome][:status]

    events = drill[:events]
    assert_equal 'config-version-v1',
                 events.find { |e| e[0] == :approval && e[1] == :config_allowed }[2][:version]

    run_event = events.find { |e| e[0] == :callback && e[1] == :run_called && e[2] == 'approved_echo' }
    refute_nil run_event
    assert_equal '127.0.0.1', run_event[3][:host]
    assert_equal '19292', run_event[3][:port]

    order = events.map { |e| [e[0], e[1], e[2]] }
    config_executed = order.index([:callback, :config_executed, 'config.ru'])
    handler_loaded = order.index([:callback, :handler_loaded, 'approved_echo'])
    handler_bound = events.index { |e| e[0] == :approval && e[1] == :handler_bound }
    run_called = order.index([:callback, :run_called, 'approved_echo'])
    assert config_executed < handler_loaded
    assert handler_loaded < handler_bound
    assert handler_bound < run_called
  end

  it 'stops the replaced-config drill before any config execution or handler run' do
    drill = result[:results].find { |r| r[:name].start_with?('2.') }
    assert_equal :denied, drill[:outcome][:status]
    error = drill[:outcome][:error]
    assert_kind_of Rackup::Approval::Denied, error
    assert_equal :config, error.stage

    events = drill[:events]
    assert events.any? { |e| e[0] == :approval && e[1] == :config_denied }
    refute events.any? { |e| e[0] == :callback && e[1] == :config_executed }
    refute events.any? { |e| e[0] == :callback && e[1] == :run_called }
    refute events.any? { |e| e[0] == :approval && %i[handler_select handler_bound].include?(e[1]) }
  end

  it 'blocks the unapproved default candidate before loading or running it' do
    drill = result[:results].find { |r| r[:name].start_with?('3.') }
    assert_equal :denied, drill[:outcome][:status]
    error = drill[:outcome][:error]
    assert_equal :handler, error.stage
    assert_includes error.message, 'blocked_echo'
    assert_includes error.message, 'default_env'

    events = drill[:events]
    assert events.any? { |e| e[0] == :callback && e[1] == :config_executed }
    select = events.find { |e| e[0] == :approval && e[1] == :handler_select }
    assert_equal 'blocked_echo', select[2][:selector]
    assert_equal :default_env, select[2][:source]
    refute events.any? { |e| e[0] == :callback && e[1] == :handler_get && e[2] == 'blocked_echo' }
    refute events.any? { |e| e[0] == :callback && e[1] == :handler_loaded && e[2] == 'blocked_echo' }
    refute events.any? { |e| e[0] == :callback && e[1] == :run_called && e[2] == 'blocked_echo' }
  end

  it 'keeps the original path working when no policy is enabled' do
    drill = result[:results].find { |r| r[:name].start_with?('4.') }
    assert_equal :started, drill[:outcome][:status]
    events = drill[:events]
    assert events.any? { |e| e[0] == :callback && e[1] == :handler_loaded && e[2] == 'blocked_echo' }
    assert events.any? { |e| e[0] == :callback && e[1] == :run_called && e[2] == 'blocked_echo' }
    refute events.any? { |e| e[0] == :approval }
  end

  it 'allows an environment-default candidate that is on the approval list' do
    drill = result[:results].find { |r| r[:name].start_with?('5.') }
    assert_equal :started, drill[:outcome][:status]
    events = drill[:events]

    select = events.find { |e| e[0] == :approval && e[1] == :handler_select }
    assert_equal 'approved_echo', select[2][:selector]
    assert_equal :default_env, select[2][:source]
    assert events.any? { |e| e[0] == :approval && e[1] == :handler_selector_allowed }

    bound = events.find { |e| e[0] == :approval && e[1] == :handler_bound }
    assert_equal true, bound[2][:approved]
    assert_includes bound[2][:registered_keys], :approved_echo

    run_event = events.find { |e| e[0] == :callback && e[1] == :run_called && e[2] == 'approved_echo' }
    refute_nil run_event
    assert_equal '19295', run_event[3][:port]
  end
end
