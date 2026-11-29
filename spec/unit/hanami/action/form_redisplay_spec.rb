# frozen_string_literal: true

RSpec.describe Hanami::Action::FormRedisplay do
  # Minimal params double exposing the same surface Hanami::Action::Params provides:
  # `#to_h` for permitted values and `#errors.to_h` for the nested error hash.
  let(:errors_class) do
    Class.new do
      def initialize(hash)
        @hash = hash
      end

      def to_h
        @hash
      end
    end
  end

  let(:params_class) do
    errors = errors_class
    Class.new do
      define_method(:initialize) do |values, failures|
        @values = values
        @failures = failures
      end

      define_method(:to_h) { @values }
      define_method(:errors) { errors.new(@failures) }
    end
  end

  def build(values, failures, private_keys: [])
    described_class.from_params(params_class.new(values, failures), private_keys: private_keys)
  end

  describe ".from_params" do
    it "keeps ordinary values verbatim so the form can be repopulated" do
      redisplay = build(
        {name: "Ada", email: "ada@example.com", age: 30, tos: true},
        {},
        private_keys: %i[password]
      )

      expect(redisplay.values).to eq(
        name: "Ada",
        email: "ada@example.com",
        age: 30,
        tos: true
      )
    end

    it "never retains the value of a private field" do
      redisplay = build(
        {name: "Ada", password: "hunter2", password_confirmation: "hunter2"},
        {password: ["is too short"]},
        private_keys: %i[password password_confirmation]
      )

      expect(redisplay.values).to eq(name: "Ada")
      expect(redisplay.to_s).not_to include("hunter2")
    end

    it "collapses every private field error to a single generic failure marker" do
      redisplay = build(
        {password: "short", password_confirmation: "mismatch"},
        {
          password: ["is too short"],
          password_confirmation: ["does not match password", "is too weak"]
        },
        private_keys: %i[password password_confirmation]
      )

      expect(redisplay.errors).to eq(
        password: [described_class::PRIVATE_FAILURE],
        password_confirmation: [described_class::PRIVATE_FAILURE]
      )
    end

    it "preserves ordinary field errors verbatim" do
      redisplay = build(
        {name: "", email: "bad"},
        {name: ["is missing"], email: ["is in invalid format"]},
        private_keys: %i[password]
      )

      expect(redisplay.errors).to eq(
        name: ["is missing"],
        email: ["is in invalid format"]
      )
    end

    it "handles nested private key paths" do
      redisplay = build(
        {account: {login: "ada", secret: "topsecret"}},
        {account: {secret: ["is missing"]}},
        private_keys: [[:account, :secret]]
      )

      expect(redisplay.values).to eq(account: {login: "ada"})
      expect(redisplay.errors).to eq(account: {secret: [described_class::PRIVATE_FAILURE]})
    end

    it "filters private values from hashes nested inside arrays" do
      redisplay = build(
        {users: [{name: "Ada", token: "abc"}, {name: "Grace", token: "def"}]},
        {},
        private_keys: [[:users, :token]]
      )

      expect(redisplay.values).to eq(users: [{name: "Ada"}, {name: "Grace"}])
    end

    it "drops values that cannot round-trip through the session, such as uploaded files" do
      redisplay = build(
        {name: "Ada", avatar: Object.new},
        {},
        private_keys: []
      )

      expect(redisplay.values).to eq(name: "Ada")
    end

    it "accepts string keys and symbolizes them" do
      redisplay = build(
        {"name" => "Ada", "password" => "hunter2"},
        {"password" => ["is missing"]},
        private_keys: %i[password]
      )

      expect(redisplay.values).to eq(name: "Ada")
      expect(redisplay.errors).to eq(password: [described_class::PRIVATE_FAILURE])
    end

    it "tolerates params without errors" do
      params = Object.new
      def params.to_h = {name: "Ada"}

      expect(described_class.from_params(params).values).to eq(name: "Ada")
    end
  end

  describe ".from_flash" do
    it "rebuilds the snapshot stored in the flash" do
      redisplay = build(
        {name: "Ada", password: "hunter2"},
        {password: ["is missing"]},
        private_keys: %i[password]
      )

      flash = Hanami::Action::Flash.new
      redisplay.store(flash)

      restored = described_class.from_flash(Hanami::Action::Flash.new(flash.next))
      expect(restored).to eq(redisplay)
    end

    it "returns an empty snapshot when the flash has no payload" do
      redisplay = described_class.from_flash(Hanami::Action::Flash.new)

      expect(redisplay).to be_empty
      expect(redisplay.values).to eq({})
      expect(redisplay.errors).to eq({})
    end
  end

  describe "#store" do
    it "writes a session-safe hash under the flash key" do
      flash = Hanami::Action::Flash.new
      build({name: "Ada"}, {name: ["is missing"]}, private_keys: []).store(flash)

      expect(flash.next).to eq(
        described_class::KEY => {
          values: {name: "Ada"},
          errors: {name: ["is missing"]}
        }
      )
    end
  end

  describe "#get" do
    it "reads nested values by key path" do
      redisplay = build({account: {login: "ada"}}, {}, private_keys: [])

      expect(redisplay.get(:account, :login)).to eq("ada")
      expect(redisplay.dig(:account, :missing)).to be_nil
    end
  end

  describe "#empty?" do
    it "is true only when there are no values or errors" do
      expect(described_class.new).to be_empty
      expect(build({name: "Ada"}, {}, private_keys: [])).not_to be_empty
    end
  end

  describe "#to_h" do
    it "serializes to a session-safe hash" do
      redisplay = build({name: "Ada"}, {name: ["x"]}, private_keys: [])

      expect(redisplay.to_h).to eq(
        values: {name: "Ada"},
        errors: {name: ["x"]}
      )
    end
  end

  describe "immutability" do
    it "freezes the snapshot" do
      expect(build({name: "Ada"}, {}, private_keys: [])).to be_frozen
    end
  end
end
