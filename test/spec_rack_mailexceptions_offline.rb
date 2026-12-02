# frozen_string_literal: true

require 'minitest/autorun'
require 'rack/mock'
require 'rack/contrib/mailexceptions'
require 'rack/contrib/route_exceptions'

class OfflineTestError < RuntimeError; end

class FormatterBoom < RuntimeError; end

# Fake sender: records messages instead of opening any network connection.
class FakeMailSender
  attr_reader :deliveries

  def initialize
    @deliveries = []
  end

  def deliver(message)
    @deliveries << message
  end
end

describe 'Rack::MailExceptions offline' do
  before do
    @sender = FakeMailSender.new
    @env = Rack::MockRequest.env_for(
      '/foo',
      'HTTP_X_REQUEST_ID' => 'req-42',
      :method => 'GET',
      :input => 'THE BODY',
      'SECRET_TOKEN' => 'do-not-leak'
    )
    @app = lambda { |env| raise OfflineTestError, 'Why, I say' }
    Rack::RouteExceptions.route(OfflineTestError, '/error/internal')
  end

  def build_mailer(app, &block)
    Rack::MailExceptions.new(app, &block)
  end

  def scoped_mailer(app = @app, &block)
    sender = @sender
    build_mailer(app) do |mail|
      mail.to 'oncall@example.com', 'backup@example.com'
      mail.scope do |exception, env|
        {
          :request_id    => env['HTTP_X_REQUEST_ID'],
          :error_class   => exception.class.name,
          :error_message => exception.message
        }
      end
      mail.formatter(&block) if block
      mail.sender sender
    end
  end

  specify 'passes only the scoped data to the custom formatter and sends it' do
    seen = nil
    mailer = scoped_mailer do |data, exception, env|
      seen = { :data => data, :exception => exception, :env => env }
      "formatted #{data[:request_id]}"
    end

    _(lambda { mailer.call(@env) }).must_raise(OfflineTestError)

    _(seen[:data]).must_equal(
      :request_id    => 'req-42',
      :error_class   => 'OfflineTestError',
      :error_message => 'Why, I say'
    )
    _(seen[:exception]).must_be_kind_of(OfflineTestError)
    _(seen[:env]).must_equal(@env)

    _(@sender.deliveries.length).must_equal(1)
    message = @sender.deliveries.first
    _(message[:to]).must_equal(['oncall@example.com', 'backup@example.com'])
    _(message[:body]).must_equal('formatted req-42')
    _(message[:subject]).must_equal('[exception] Why, I say')
    _(@env['mail.sent']).must_equal(true)
  end

  specify 'falls back with the same scoped data when the formatter raises' do
    mailer = scoped_mailer(@app) { |_data, _exception, _env| raise FormatterBoom, 'formatter exploded' }

    _(lambda { mailer.call(@env) }).must_raise(OfflineTestError)

    _(@sender.deliveries.length).must_equal(1)
    body = @sender.deliveries.first[:body]
    _(body).must_match(/A OfflineTestError occurred: Why, I say/)
    _(body).must_match(/request_id: "req-42"/)
    _(body).must_match(/error_class: "OfflineTestError"/)
    _(body).must_match(/error_message: "Why, I say"/)
    _(body).wont_match(/do-not-leak/)
    _(body).wont_match(/SECRET_TOKEN/)
    _(body).wont_match(/THE BODY/)
  end

  specify 're-raises the original exception for an outer handler after notifying' do
    seen_by_outer = nil
    outer = lambda do |env|
      mailer = scoped_mailer(@app) { |data, _, _| "formatted #{data[:request_id]}" }
      begin
        mailer.call(env)
      rescue OfflineTestError => exception
        seen_by_outer = exception
        [500, {'content-type' => 'text/plain'}, ['outer error page']]
      end
    end

    status, _headers, _body = outer.call(@env)

    _(status).must_equal(500)
    _(seen_by_outer).must_be_kind_of(OfflineTestError)
    _(seen_by_outer.message).must_equal('Why, I say')
    _(@sender.deliveries.length).must_equal(1)
    _(@env['mail.sent']).must_equal(true)
  end

  specify 'works with an inner routing handler while keeping the original object' do
    routed_exception = nil
    inner_app = lambda do |env|
      if env['PATH_INFO'] == '/error/internal'
        routed_exception = env[Rack::RouteExceptions::EXCEPTION]
        next [200, {'content-type' => 'text/plain'}, ['error page']]
      end
      raise OfflineTestError, 'Why, I say'
    end
    router = Rack::RouteExceptions.new(inner_app)
    mailer = scoped_mailer(router) { |data, _, _| "formatted #{data[:request_id]}" }

    status, _headers, body = mailer.call(@env)
    response_body = body.each.to_a.join
    body.close if body.respond_to?(:close)

    _(status).must_equal(200)
    _(response_body).must_equal('error page')
    _(routed_exception).must_be_kind_of(OfflineTestError)
    _(routed_exception.message).must_equal('Why, I say')
  end

  specify 'renders the legacy template through the sender when no scope is set' do
    mailer = build_mailer(@app) do |mail|
      mail.to 'oncall@example.com'
      mail.sender @sender
    end

    _(lambda { mailer.call(@env) }).must_raise(OfflineTestError)

    message = @sender.deliveries.first
    _(message[:to]).must_equal(['oncall@example.com'])
    _(message[:body]).must_match(/A OfflineTestError occured/)
    _(message[:body]).must_match(/THE BODY/)
    _(message[:body]).must_match(/Rack Environment:/)
  end

  specify 'does not touch the network or the mail gem with an injected sender' do
    mailer = scoped_mailer { |data, _, _| data[:request_id] }

    _(defined?(Mail)).must_be_nil
    _(lambda { mailer.call(@env) }).must_raise(OfflineTestError)
    _(defined?(Mail)).must_be_nil
    _(@sender.deliveries.length).must_equal(1)
  end
end
