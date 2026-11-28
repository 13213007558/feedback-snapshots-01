# frozen_string_literal: true

require 'action_controller'
require 'spec_helper'
require 'rack/mock'

class AuthorizationFlowAudit
  Entry = Struct.new(:name, :detail)

  attr_reader :entries

  def initialize
    @entries = []
  end

  def record(name, detail = nil)
    @entries << Entry.new(name, detail)
  end

  def named?(name)
    entries.any? { |entry| entry.name == name }
  end

  def action_reached?
    named?(:action)
  end

  def write_performed?
    named?(:write)
  end

  def handled_denial?
    named?(:denial_handled)
  end

  def authorization_decision
    return :skipped if named?(:authorization_skipped)
    return :allowed if named?(:authorization_allowed)
    return :denied if named?(:authorization_denied)

    :missing
  end
end

class AuthorizationFlowAllowingAbility
  include CanCan::Ability

  def initialize
    can :update, :record
  end
end

class AuthorizationFlowDenyingAbility
  include CanCan::Ability

  def initialize; end
end

class AuthorizationFlowController < ActionController::Base
  class_attribute :test_ability, :test_audit

  check_authorization

  rescue_from CanCan::AccessDenied do |exception|
    test_audit.record(:denial_handled, action: exception.action, subject: exception.subject)
    render plain: "handled:#{exception.action}", status: :forbidden
  end

  skip_authorization_check only: :skipped_update
  before_action :record_skip, only: :skipped_update
  before_action :authorize_update, only: :update

  def update
    record_and_write(:update)
    render plain: 'updated'
  end

  def skipped_update
    record_and_write(:skipped_update)
    render plain: 'skipped'
  end

  def unbound_update
    record_and_write(:unbound_update)
    render plain: 'unbound'
  end

  private

  def authorize_update
    authorize! :update, :record
    test_audit.record(:authorization_allowed, action: :update, subject: :record)
  rescue CanCan::AccessDenied
    test_audit.record(:authorization_denied, action: :update, subject: :record)
    raise
  end

  def record_skip
    test_audit.record(:authorization_skipped, marker: instance_variable_get(:@_authorized))
  end

  def record_and_write(name)
    test_audit.record(:action, name: name)
    test_audit.record(:write, name: name)
  end

  def current_ability
    test_ability
  end
end

class AuthorizationFlowResult
  attr_reader :status, :body, :exception, :audit

  def initialize(status: nil, body: nil, exception: nil, audit:)
    @status = status
    @body = body
    @exception = exception
    @audit = audit
  end

  def authorization_decision
    audit.authorization_decision
  end

  def reached_action?
    audit.action_reached?
  end

  def wrote?
    audit.write_performed?
  end

  def handled_denial?
    audit.handled_denial?
  end

  def action_should_run?
    authorization_decision != :denied
  end

  def authorization_bound?
    %i[allowed denied skipped].include?(authorization_decision)
  end

  def authorization_alarm
    exception if exception.is_a?(CanCan::AuthorizationNotPerformed)
  end

  def authorization_alarm?
    !authorization_alarm.nil?
  end
end

describe 'authorization flow through a controller request' do
  def perform_request(action, ability)
    audit = AuthorizationFlowAudit.new
    AuthorizationFlowController.test_ability = ability
    AuthorizationFlowController.test_audit = audit
    response = get(action)
    AuthorizationFlowResult.new(status: response.status, body: response.body, audit: audit)
  rescue CanCan::AuthorizationNotPerformed => exception
    AuthorizationFlowResult.new(exception: exception, audit: audit)
  end

  def get(action)
    Rack::MockRequest.new(AuthorizationFlowController.action(action)).get("/authorization_flow/#{action}")
  end

  def event_names(result)
    result.audit.entries.map(&:name)
  end

  context 'with an ordinary request that the ability allows' do
    it 'reaches the action and performs the write, matching the authorization decision' do
      result = perform_request(:update, AuthorizationFlowAllowingAbility.new)

      expect(result.status).to eq(200)
      expect(result.body).to eq('updated')
      expect(result.exception).to be_nil
      expect(result.authorization_decision).to eq(:allowed)
      expect(event_names(result).last(2)).to eq(%i[action write])
      expect(result.reached_action?).to be(true)
      expect(result.wrote?).to be(true)
      expect(result.reached_action?).to eq(result.action_should_run?)
    end
  end

  context 'with an action that explicitly skips the authorization check' do
    it 'reaches the action and performs the write even when the ability denies' do
      result = perform_request(:skipped_update, AuthorizationFlowDenyingAbility.new)

      expect(result.status).to eq(200)
      expect(result.body).to eq('skipped')
      expect(result.exception).to be_nil
      expect(result.authorization_decision).to eq(:skipped)
      expect(result.audit.entries.first.detail).to eq(marker: true)
      expect(event_names(result)).to eq(%i[authorization_skipped action write])
      expect(result.reached_action?).to be(true)
      expect(result.wrote?).to be(true)
      expect(result.reached_action?).to eq(result.action_should_run?)
    end
  end

  context 'with a denial converted by the controller error handling' do
    it 'does not reach the action or perform the write, and raises no missing-authorization alarm' do
      result = perform_request(:update, AuthorizationFlowDenyingAbility.new)

      expect(result.status).to eq(403)
      expect(result.body).to eq('handled:update')
      expect(result.exception).to be_nil
      expect(result.handled_denial?).to be(true)
      expect(result.authorization_decision).to eq(:denied)
      expect(result.reached_action?).to be(false)
      expect(result.wrote?).to be(false)
      expect(result.reached_action?).to eq(result.action_should_run?)
    end
  end

  context 'with an action that has no authorization binding' do
    it 'runs the action before raising the alarm, even though the ability allows it' do
      result = perform_request(:unbound_update, AuthorizationFlowAllowingAbility.new)

      expect(result.authorization_alarm).to be_a(CanCan::AuthorizationNotPerformed)
      expect(result.authorization_decision).to eq(:missing)
      expect(result.reached_action?).to be(true)
      expect(result.wrote?).to be(true)
      expect(result.status).to be_nil
      expect(result.body).to be_nil
    end

    it 'raises the same missing-binding alarm when the ability would have denied as well' do
      result = perform_request(:unbound_update, AuthorizationFlowDenyingAbility.new)

      expect(result.authorization_alarm).to be_a(CanCan::AuthorizationNotPerformed)
      expect(result.authorization_decision).to eq(:missing)
      expect(result.reached_action?).to be(true)
      expect(result.wrote?).to be(true)
    end
  end

  it 'uses the authorization decision as the single criterion for effects and alarms' do
    scenarios = [
      { label: 'ordinary allow', action: :update, ability: AuthorizationFlowAllowingAbility.new,
        decision: :allowed, reached: true, wrote: true, alarm: false },
      { label: 'explicit skip', action: :skipped_update, ability: AuthorizationFlowDenyingAbility.new,
        decision: :skipped, reached: true, wrote: true, alarm: false },
      { label: 'handled denial', action: :update, ability: AuthorizationFlowDenyingAbility.new,
        decision: :denied, reached: false, wrote: false, alarm: false },
      { label: 'unbound check', action: :unbound_update, ability: AuthorizationFlowAllowingAbility.new,
        decision: :missing, reached: true, wrote: true, alarm: true }
    ]

    scenarios.each do |scenario|
      result = perform_request(scenario[:action], scenario[:ability])
      label = scenario[:label]

      expect(result.authorization_decision).to eq(scenario[:decision]), label
      expect(result.reached_action?).to eq(scenario[:reached]), label
      expect(result.wrote?).to eq(scenario[:wrote]), label
      expect(result.authorization_alarm?).to eq(scenario[:alarm]), label
      expect(result.reached_action?).to eq(result.action_should_run?), label
      expect(result.wrote?).to eq(result.action_should_run?), label
      expect(result.authorization_alarm?).to eq(!result.authorization_bound?), label
    end
  end
end
