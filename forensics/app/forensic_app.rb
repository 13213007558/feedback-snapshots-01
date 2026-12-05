# frozen_string_literal: true

# The single Rack application used by BOTH replay scenarios.
#
# It does not trust or annotate provenance itself: it only reports the
# security-relevant subset of the Rack environment it actually received,
# plus the values Rack::Request derives from that environment. All provenance
# classification is done by the replay harness and REPORT.md.

require 'json'
require 'rack'

module ForensicApp
  RECEIPT_SCHEMA = 'rack-forensic-receipt/1'

  # Allowlist of security-relevant request facts. No request body, cookies,
  # authorization headers or free-form headers are serialized.
  OBSERVED_KEYS = %w[
    REQUEST_METHOD
    REQUEST_URI
    REQUEST_PATH
    PATH_INFO
    SCRIPT_NAME
    QUERY_STRING
    SERVER_NAME
    SERVER_PORT
    SERVER_PROTOCOL
    SERVER_SOFTWARE
    GATEWAY_INTERFACE
    HTTPS
    REMOTE_ADDR
    REMOTE_HOST
    REMOTE_USER
    HTTP_HOST
    HTTP_X_FORWARDED_PROTO
    HTTP_X_FORWARDED_SCHEME
    HTTP_X_FORWARDED_SSL
    HTTP_FORWARDED
    HTTP_X_REQUEST_ID
    HTTP_CONNECTION
    HTTP_USER_AGENT
    rack.url_scheme
    rack.hijack?
  ].freeze

  module_function

  def call(env)
    request = Rack::Request.new(env)

    observed = {}
    OBSERVED_KEYS.each do |key|
      # :absent means the key never reached the app; a present nil/empty
      # value is preserved by the JSON encoding as null / "".
      observed[key] = env.key?(key) ? env[key] : :absent
    end

    receipt = {
      schema: RECEIPT_SCHEMA,
      app_file: __FILE__,
      captured_at: ENV['FORENSIC_REPLAY_AT'] || Time.now.utc.iso8601,
      runtime: {
        ruby_version: RUBY_VERSION,
        rack_version: Rack::VERSION
      },
      observed_env: observed,
      rack_derived: {
        request_path: request.path,
        fullpath: request.fullpath,
        scheme: request.scheme,
        ssl?: request.ssl?,
        host: request.host,
        port: request.port
      },
      adapter_runtime: {
        rack_input_class: env['rack.input']&.class&.name,
        rack_errors_class: env['rack.errors']&.class&.name,
        rack_hijack_value: env['rack.hijack?'],
        env_key_count: env.size,
        env_keys: env.keys.sort
      },
      redaction_notice: 'Allowlisted security-relevant keys only; synthetic replay fixtures; no request body or secrets.'
    }

    body = JSON.pretty_generate(receipt)
    [
      200,
      {
        'content-type' => 'application/json; charset=utf-8',
        'content-length' => body.bytesize.to_s
      },
      [body]
    ]
  end
end
