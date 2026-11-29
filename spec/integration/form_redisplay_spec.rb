# frozen_string_literal: true

require "json"
require "rack/test"
require "rack/session"
require "hanami/router"

# End-to-end coverage for the secure Post/Redirect/Get form flow:
#
# - A failed POST redirects back to the real form (303 See Other).
# - Ordinary, already-entered values are repopulated.
# - Private values (passwords) are never written to the session or sent back to the browser; only
#   a single generic failure marker is retained for them.
# - The redisplay payload lives in the one-shot flash and is cleared after a single render.
# - A valid submission reaches the business layer with the real secret intact, and nothing secret
#   is left in the session.
RSpec.describe "Form redisplay" do
  include Rack::Test::Methods

  # Fields whose submitted value must never be persisted in the session or rendered back.
  PRIVATE_KEYS = %i[password password_confirmation].freeze

  # Stand-in for the business persistence layer; records exactly what the action submits.
  module SignupRecords
    class << self
      def records
        @records ||= []
      end

      def reset!
        @records = []
      end

      def create(attributes)
        records << attributes
      end
    end
  end

  # Minimal contract stand-in exposing the same surface as a dry-validation contract used through
  # Hanami::Action::Params: permitted values via `#to_h` and a nested error hash via `#errors`.
  class SignupContract
    Result = Struct.new(:values, :failures) do
      def to_h
        values
      end

      def errors
        self
      end
    end

    def call(input)
      values = input.slice(*%i[name email website password password_confirmation])
      failures = {}

      failures[:name] = ["is missing"] if values[:name].to_s.strip.empty?
      if values[:email].to_s.strip.empty?
        failures[:email] = ["is missing"]
      elsif values[:email] !~ /@/
        failures[:email] = ["is in invalid format"]
      end
      if values[:password].to_s.empty?
        failures[:password] = ["is missing"]
      elsif values[:password].length < 8
        failures[:password] = ["is too short"]
      end
      if values[:password_confirmation].to_s.empty?
        failures[:password_confirmation] = ["is missing"]
      elsif values[:password_confirmation] != values[:password]
        failures[:password_confirmation] = ["does not match password"]
      end

      Result.new(values, failures)
    end
  end

  # Params wrapper mirroring Hanami::Action::Params' public surface (#to_h, #errors, #valid?).
  class FormParams
    attr_reader :errors

    def initialize(raw, contract)
      result = contract.call(raw)
      @params = result.to_h
      @errors = result.failures
      freeze
    end

    def valid?
      errors.empty?
    end

    def to_h
      @params
    end

    def [](key)
      @params[key]
    end
  end

  module Signup
    class Form < Hanami::Action
      include Hanami::Action::Session

      def handle(request, response)
        redisplay = Hanami::Action::FormRedisplay.from_flash(request.flash)

        response.format = :json
        response.body = JSON.generate(
          values: redisplay.values,
          errors: redisplay.errors,
          redisplay_present: request.flash.key?(Hanami::Action::FormRedisplay::KEY)
        )
      end
    end

    class Create < Hanami::Action
      include Hanami::Action::Session

      def handle(request, response)
        params = FormParams.new(request.params.to_h, SignupContract.new)

        unless params.valid?
          Hanami::Action::FormRedisplay
            .from_params(params, private_keys: PRIVATE_KEYS)
            .store(response.flash)

          response.redirect_to "/signup", status: 303
          return
        end

        # The real secret is handed to the business layer only.
        SignupRecords.create(params.to_h)
        response.flash[:notice] = "Welcome, #{params[:name]}!"
        response.redirect_to "/welcome", status: 303
      end
    end

    class Welcome < Hanami::Action
      include Hanami::Action::Session

      def handle(request, response)
        response.format = :json
        response.body = JSON.generate(notice: request.flash[:notice])
      end
    end

    class SessionInspector < Hanami::Action
      include Hanami::Action::Session

      def handle(request, response)
        response.format = :json
        response.body = JSON.generate(session: request.session.to_h)
      end
    end
  end

  let(:app) do
    router = Hanami::Router.new do
      get  "/signup",  to: Signup::Form.new
      post "/signup",  to: Signup::Create.new
      get  "/welcome", to: Signup::Welcome.new
      get  "/session", to: Signup::SessionInspector.new
    end

    Rack::Builder.new do
      use Rack::Session::Cookie, secret: SecureRandom.hex(64)
      run router
    end.to_app
  end

  let(:invalid_payload) do
    {
      name: "Ada Lovelace",
      email: "not-an-email",
      website: "https://ada.example",
      password: "short",
      password_confirmation: "different-secret"
    }
  end

  let(:valid_payload) do
    {
      name: "Ada Lovelace",
      email: "ada@example.com",
      website: "https://ada.example",
      password: "a-strong-passphrase",
      password_confirmation: "a-strong-passphrase"
    }
  end

  before { SignupRecords.reset! }

  def json_body
    JSON.parse(last_response.body, symbolize_names: true)
  end

  it "redirects a failed POST back to the form and repopulates only ordinary fields" do
    post "/signup", invalid_payload

    expect(last_response.status).to eq(303)
    expect(last_response.headers["Location"]).to eq("/signup")

    follow_redirect!
    expect(last_response.status).to eq(200)

    body = json_body

    expect(body[:values]).to eq(
      name: "Ada Lovelace",
      email: "not-an-email",
      website: "https://ada.example"
    )
    expect(body[:values]).not_to have_key(:password)
    expect(body[:values]).not_to have_key(:password_confirmation)
    expect(last_response.body).not_to include("short")
    expect(last_response.body).not_to include("different-secret")

    expect(body[:errors]).to eq(
      email: ["is in invalid format"],
      password: [Hanami::Action::FormRedisplay::PRIVATE_FAILURE.to_s],
      password_confirmation: [Hanami::Action::FormRedisplay::PRIVATE_FAILURE.to_s]
    )
  end

  it "writes only sanitized data to the session flash" do
    post "/signup", invalid_payload

    # Inspect before the form action sweeps the one-shot flash.
    get "/session"
    session = json_body[:session]
    payload = session.fetch(:_flash).fetch(:form_redisplay)

    expect(payload).to eq(
      values: {
        name: "Ada Lovelace",
        email: "not-an-email",
        website: "https://ada.example"
      },
      errors: {
        email: ["is in invalid format"],
        password: [Hanami::Action::FormRedisplay::PRIVATE_FAILURE.to_s],
        password_confirmation: [Hanami::Action::FormRedisplay::PRIVATE_FAILURE.to_s]
      }
    )

    expect(JSON.generate(session)).not_to include("short")
    expect(JSON.generate(session)).not_to include("different-secret")
  end

  it "clears the redisplay payload after the form is rendered once" do
    post "/signup", invalid_payload
    follow_redirect!

    get "/signup"
    body = json_body

    expect(body[:values]).to eq({})
    expect(body[:errors]).to eq({})
    expect(body[:redisplay_present]).to be(false)
  end

  it "completes a normal save and submits the real secret to the business layer only" do
    post "/signup", valid_payload

    expect(last_response.status).to eq(303)
    expect(last_response.headers["Location"]).to eq("/welcome")

    follow_redirect!
    expect(json_body).to eq(notice: "Welcome, Ada Lovelace!")

    expect(SignupRecords.records).to eq([
      {
        name: "Ada Lovelace",
        email: "ada@example.com",
        website: "https://ada.example",
        password: "a-strong-passphrase",
        password_confirmation: "a-strong-passphrase"
      }
    ])

    get "/session"
    session = json_body[:session]
    expect(JSON.generate(session)).not_to include("a-strong-passphrase")
    expect(session).not_to have_key(:_flash)
  end
end
