# frozen_string_literal: true

# Custom OAUTH_DEBUG formatter example.
#
# The example sends a failing token exchange through a local Faraday test
# adapter (no network), prints the debug record as JSON, and then prints the
# raised OAuth2::Error summary. Both diagnostics follow the shared
# OAuth2::PublicationPolicy while the local error body keeps the original value.
#
# Run: ruby examples/custom_log_formatter.rb

ENV["OAUTH_DEBUG"] = "true"

require "json"
require "logger"
require "oauth2"

class PublishedEventFormatter < Logger::Formatter
  def call(severity, _time, _progname, message)
    payload = message.is_a?(String) ? message : OAuth2::PublicationPolicy.inspect_text(message)
    kind = payload.start_with?("request:") ? "request" : "response"
    "#{JSON.dump("kind" => kind, "event" => payload, "severity" => severity.downcase)}\n"
  end
end

OAuth2.configure do |config|
  # Provider extension attributes are published only when explicitly approved.
  config.published_error_keys = config.filtered_debug_keys + ["tenant_credential"]
end

logger = Logger.new($stdout)
logger.formatter = PublishedEventFormatter.new

client = OAuth2::Client.new(
  "demo-client",
  "demo-secret",
  site: "https://provider.example",
  auth_scheme: :request_body,
  logger: logger
) do |builder|
  builder.request(:url_encoded)
  builder.adapter(:test) do |stub|
    stub.post("/oauth/token") do
      [
        400,
        {"Content-Type" => "application/json"},
        JSON.dump(
          "error" => "invalid_grant",
          "error_description" => "bad authorization code",
          "client_secret" => "demo-secret",
          "extension" => {"tenant_credential" => "extension-secret", "note" => "visible"}
        ),
      ]
    end
  end
end

begin
  client.auth_code.get_token("demo-code", code_verifier: "demo-verifier")
rescue OAuth2::Error => error
  puts
  puts "published error summary:"
  puts error.message
  puts
  puts "local error body keeps the original value: #{error.body.include?("demo-secret")}"
end
