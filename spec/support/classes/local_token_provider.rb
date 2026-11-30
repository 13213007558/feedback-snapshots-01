# frozen_string_literal: true

# A self-contained OAuth2 provider that only returns local responses.
#
# Both the token endpoint and the protected resource endpoint are served by
# Faraday's test adapter, so no network traffic ever leaves the process.
# It records every refresh token it receives and every Authorization header
# it sees, so specs can verify which credential a request actually used.
#
# Two flavors demonstrate the two refresh behaviors seen in the wild:
#   LocalTokenProvider.rotating      — every refresh also rotates the refresh token (替换)
#   LocalTokenProvider.non_rotating  — refresh responses omit the refresh token (沿用)
class LocalTokenProvider
  SITE = "https://provider.local"
  TOKEN_PATH = "/oauth/token"
  RESOURCE_PATH = "/resource"

  # Refresh token values this provider received, in request order
  attr_reader :received_refresh_tokens
  # Authorization header values this provider received, in request order
  attr_reader :seen_authorizations

  class << self
    def rotating(**options)
      new(rotate_refresh_token: true, **options)
    end

    def non_rotating(**options)
      new(rotate_refresh_token: false, **options)
    end
  end

  def initialize(rotate_refresh_token:, **options)
    @rotate_refresh_token = rotate_refresh_token
    @issued_count = 0
    @received_refresh_tokens = []
    @seen_authorizations = []
    @client = build_client
  end

  # The OAuth2::Client wired to this provider's local endpoints
  #
  # @return [OAuth2::Client]
  attr_reader :client

  # The credential initially issued to the background service
  #
  # @return [OAuth2::AccessToken]
  def issue_token
    OAuth2::AccessToken.from_hash(client, {
      "access_token" => "local-access-0",
      "refresh_token" => "local-refresh-0",
      "expires_in" => 600,
    })
  end

private

  def build_client
    provider = self
    OAuth2::Client.new("local-client-id", "local-client-secret", site: SITE) do |builder|
      builder.request(:url_encoded)
      builder.adapter(:test) do |stub|
        stub.post(TOKEN_PATH) { |env| provider.send(:handle_token_request, env) }
        stub.get(RESOURCE_PATH) { |env| provider.send(:handle_resource_request, env) }
      end
    end
  end

  def handle_token_request(env)
    params = Rack::Utils.parse_query(env[:body])
    @received_refresh_tokens << params["refresh_token"]
    @issued_count += 1
    body = {
      "access_token" => "local-access-#{@issued_count}",
      "expires_in" => 600,
    }
    body["refresh_token"] = "local-refresh-#{@issued_count}" if @rotate_refresh_token
    [200, {"Content-Type" => "application/json"}, JSON.dump(body)]
  end

  def handle_resource_request(env)
    @seen_authorizations << env[:request_headers]["Authorization"]
    [200, {"Content-Type" => "text/plain"}, "ok"]
  end
end
