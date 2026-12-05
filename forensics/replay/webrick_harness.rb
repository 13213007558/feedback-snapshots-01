# frozen_string_literal: true

require_relative 'common'
ForensicsCommon.setup_load_path

require 'stringio'
require 'webrick'
require 'rackup/handler/webrick'
require_relative '../app/forensic_app'

module ForensicWEBrick
  module_function

  CONFIG_KEYS = %i[
    DoNotListen BindAddress Port ServerName HTTPVersion ServerSoftware SSLEnable
  ].freeze

  def build_server(config_overrides)
    config = {
      DoNotListen: true,
      BindAddress: '127.0.0.1',
      Port: 18080,
      ServerName: 'relay.example.test',
      Logger: WEBrick::Log.new(nil, WEBrick::BasicLog::WARN),
      AccessLog: []
    }.merge(config_overrides)

    # Real Rackup::Handler::WEBrick::Server (the class used by `rackup -s webrick`),
    # with DoNotListen so no TCP bind is attempted inside the sandbox.
    Rackup::Handler::WEBrick::Server.new(ForensicApp, config)
  end

  def serialize_config(config)
    CONFIG_KEYS.to_h do |key|
      value = config[key]
      [key.to_s, value.respond_to?(:to_s) && !value.is_a?(Numeric) ? value.to_s : value]
    end
  rescue => error
    { 'serialization_error' => error.message }
  end

  # Drive one raw HTTP request byte string through the REAL WEBrick parser and
  # the REAL Rackup::Handler::WEBrick#service adapter, without opening a socket.
  def run_raw(raw_bytes, config_overrides = {})
    server = build_server(config_overrides)
    config = server.config

    request = WEBrick::HTTPRequest.new(config)

    parse_error = nil
    begin
      request.parse(StringIO.new(raw_bytes))
    rescue => error
      parse_error = {
        class: error.class.name,
        message: error.message,
        backtrace: error.backtrace.first(8)
      }
    end

    # Exact pre-adapter CGI-style metavariables WEBrick produced. This is the
    # "upstream (server) given" layer before the rackup adapter updates env.
    meta_vars_raw =
      begin
        request.meta_vars
      rescue => error
        { '__meta_vars_error__' => { class: error.class.name, message: error.message } }
      end

    response = WEBrick::HTTPResponse.new(config)

    service_error = nil
    begin
      Rackup::Handler::WEBrick.new(server, ForensicApp).service(request, response)
    rescue => error
      service_error = {
        class: error.class.name,
        message: error.message,
        backtrace: error.backtrace.first(12)
      }
    end

    response_headers =
      if response.respond_to?(:header)
        response.header
      else
        response.instance_variable_get(:@header)
      end

    receipt =
      begin
        JSON.parse(response.body)
      rescue JSON::ParserError => error
        { '__receipt_parse_error__' => error.message, 'body_prefix' => response.body.to_s[0, 500] }
      end

    request_facts =
      begin
        {
          unparsed_uri: request.unparsed_uri,
          request_uri: request.request_uri&.to_s,
          host_method: request.host,
          port_method: request.port,
          server_name_method: request.server_name,
          # WEBrick's own ssl? reads @request_uri.scheme and crashes for the
          # asterisk target because parse returns before building @request_uri.
          ssl_request?:
            begin
              request.ssl?
            rescue StandardError => error
              { error: error.class.name, message: error.message }
            end
        }
      rescue StandardError => error
        { facts_error: { class: error.class.name, message: error.message } }
      end

    {
      raw_request: raw_bytes,
      server_config: serialize_config(config),
      request_facts: request_facts,
      meta_vars_raw: meta_vars_raw,
      parse_error: parse_error,
      service_error: service_error,
      response_status: response.status,
      response_headers: response_headers,
      app_receipt: receipt
    }
  end
end
