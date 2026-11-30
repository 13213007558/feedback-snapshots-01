# frozen_string_literal: true

RSpec.describe OAuth2::PublicationPolicy do
  def with_policy(keys: nil, label: nil)
    original_keys = OAuth2.config[:published_error_keys]
    original_label = OAuth2.config[:published_error_label]
    begin
      OAuth2.config[:published_error_keys] = keys if keys
      OAuth2.config[:published_error_label] = label if label
      yield
    ensure
      OAuth2.config[:published_error_keys] = original_keys
      OAuth2.config[:published_error_label] = original_label
    end
  end

  describe "::sanitize with structured data" do
    it "redacts configured keys in nested hashes" do
      sanitized = described_class.sanitize({
        "grant_type" => "refresh_token",
        "client_secret" => "shhh",
        "extension" => {"access_token" => "tok", "note" => "visible"},
      })

      expect(sanitized["client_secret"]).to eq("[FILTERED]")
      expect(sanitized["extension"]["access_token"]).to eq("[FILTERED]")
      expect(sanitized["extension"]["note"]).to eq("visible")
      expect(sanitized["grant_type"]).to eq("refresh_token")
    end

    it "leaves the original structure untouched" do
      original = {"client_secret" => "shhh", "note" => "visible"}

      described_class.sanitize(original)

      expect(original).to eq("client_secret" => "shhh", "note" => "visible")
    end

    it "publishes a non-secret business code outside an authorization_code exchange" do
      sanitized = described_class.sanitize({"error" => "invalid_grant", "code" => "error-123"})

      expect(sanitized["code"]).to eq("error-123")
    end

    it "redacts the authorization code in an authorization_code exchange" do
      sanitized = described_class.sanitize({
        "grant_type" => "authorization_code",
        "code" => "the-code",
        "state" => "ok-state",
      })

      expect(sanitized["code"]).to eq("[FILTERED]")
      expect(sanitized["state"]).to eq("ok-state")
    end

    it "redacts filtered keys in pair arrays and arrays of hashes" do
      pairs = described_class.sanitize([["grant_type", "authorization_code"], ["code", "the-code"], ["client_secret", "shhh"]])
      hashes = described_class.sanitize([{"access_token" => "tok"}])

      expect(pairs[2]).to eq(["client_secret", "[FILTERED]"])
      expect(pairs[1]).to eq(["code", "[FILTERED]"])
      expect(hashes.first["access_token"]).to eq("[FILTERED]")
    end

    it "survives cyclic structures" do
      cyclic = {"client_secret" => "shhh"}
      cyclic["self"] = cyclic

      sanitized = described_class.sanitize(cyclic)

      expect(sanitized["client_secret"]).to eq("[FILTERED]")
      expect(sanitized["self"]).not_to equal(cyclic)
    end

    it "leaves non-string values alone" do
      expect(described_class.sanitize(nil)).to be_nil
      expect(described_class.sanitize(42)).to eq(42)
    end

    it "redacts authorization keys at any depth" do
      sanitized = described_class.sanitize({"Authorization" => "Bearer token", :authorization => "Bearer token", "note" => "visible"})

      expect(sanitized["Authorization"]).to eq("[FILTERED]")
      expect(sanitized[:authorization]).to eq("[FILTERED]")
      expect(sanitized["note"]).to eq("visible")
    end

    it "does not redact a code value in an unrelated exchange" do
      sanitized = described_class.sanitize({"grant_type" => "client_credentials", "code" => "business-code"})

      expect(sanitized["code"]).to eq("business-code")
    end
  end

  describe "::scrub with serialized text" do
    it "redacts JSON bodies" do
      text = '{"grant_type":"refresh_token","client_secret":"shhh","token_type":"Bearer"}'

      scrubbed = described_class.scrub(text)

      expect(scrubbed).not_to include("shhh")
      expect(scrubbed).to include("token_type")
    end

    it "redacts form-encoded bodies" do
      text = "client_secret=shhh&grant_type=authorization_code&code=the-code&token_type=Bearer"

      scrubbed = described_class.scrub(text, contextual: true)

      expect(scrubbed).not_to include("shhh")
      expect(scrubbed).not_to include("the-code")
      expect(scrubbed).to include("token_type=Bearer")
    end

    it "redacts inspect-shaped hashes" do
      scrubbed = described_class.scrub({:client_secret => "shhh", :note => "visible"}.inspect)

      expect(scrubbed).not_to include("shhh")
      expect(scrubbed).to include("visible")
    end

    it "redacts authorization header lines" do
      expect(described_class.scrub("Authorization: Bearer super-secret-token")).to include("Authorization: [FILTERED]")
      expect(described_class.scrub("Proxy-Authorization: Basic abc")).to include("Proxy-Authorization: [FILTERED]")
    end

    it "does not scrub values that merely contain a filtered word" do
      expect(described_class.scrub("token_type=Bearer&note=visible")).to eq("token_type=Bearer&note=visible")
    end

    it "survives invalid UTF-8" do
      text = String.new("client_secret=\xFF").force_encoding(Encoding::UTF_8)

      expect { described_class.scrub(text) }.not_to raise_error
      expect(described_class.scrub(text)).to include("client_secret=")
    end
  end

  describe "::inspect_text" do
    it "publishes a redacted inspect string without pretty-printing" do
      rendered = described_class.inspect_text({:client_secret => "shhh", :note => "visible"})

      expect(rendered).not_to include("shhh")
      expect(rendered).to include("note")
      expect(rendered).to eq('{client_secret: "[FILTERED]", note: "visible"}')
    end

    it "keeps cyclic markers instead of raising" do
      cyclic = {}
      cyclic[:self] = cyclic
      cyclic[:client_secret] = "shhh"

      rendered = described_class.inspect_text(cyclic)

      expect(rendered).not_to include("shhh")
      expect(rendered).to include("...")
    end
  end

  describe "configuration" do
    it "uses the configured label" do
      with_policy(label: "[REDACTED]") do
        expect(described_class.scrub("client_secret=shhh")).to include("[REDACTED]")
      end
    end

    it "uses configured keys, including provider extension attributes" do
      original_keys = OAuth2.config[:published_error_keys]
      begin
        OAuth2.config[:published_error_keys] = OAuth2.config[:filtered_debug_keys] + ["tenant_credential"]
        sanitized = described_class.sanitize({"tenant_credential" => "ext"})
        expect(sanitized["tenant_credential"]).to eq("[FILTERED]")
      ensure
        OAuth2.config[:published_error_keys] = original_keys
      end
    end

    it "falls back to filtered_debug_keys when no override is configured" do
      expect(described_class.published_keys).to eql(OAuth2.config[:filtered_debug_keys].map(&:downcase))
    end

    it "falls back to the auth-sanitizer label when no label is configured" do
      with_policy(label: nil) do
        expect(described_class.label).to be_a(String)
        expect(described_class.label).not_to be_empty
      end
    end
  end

  describe OAuth2::PublicationPolicy::SanitizedLogger do
    subject(:logger) { described_class.new(target) }

    let(:target) { Logger.new(io) }
    let(:io) { StringIO.new }

    it "scrubs string messages passed to level methods" do
      logger.info("client_secret=shhh&note=visible")

      expect(io.string).not_to include("shhh")
      expect(io.string).to include("note=visible")
    end

    it "scrubs lazily evaluated blocks" do
      logger.debug { "Authorization: Bearer super-secret" }

      expect(io.string).not_to include("super-secret")
    end

    it "scrubs add and << payloads" do
      logger.add(Logger::INFO, "client_secret=shhh")
      logger << "access_token=the-token"

      expect(io.string).not_to include("shhh")
      expect(io.string).not_to include("the-token")
    end
  end
end
