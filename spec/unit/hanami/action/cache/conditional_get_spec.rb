# frozen_string_literal: true

RSpec.describe Hanami::Action::Cache::ConditionalGet do
  def env_for(headers = {})
    Rack::MockRequest.env_for("/resource", headers)
  end

  def reason(headers, options)
    described_class.new(env_for(headers), options).reason
  end

  describe "#reason" do
    it "reports an unconditional request" do
      expect(reason({}, etag: "v1")).to eq(:unconditional)
    end

    it "reports a matching validator as a hit" do
      expect(reason({"HTTP_IF_NONE_MATCH" => "v1"}, etag: "v1")).to eq(:hit)
    end

    it "reports a stale validator as a mismatch" do
      expect(reason({"HTTP_IF_NONE_MATCH" => "v2"}, etag: "v1")).to eq(:mismatch)
    end

    it "accepts weak and quoted entity tags" do
      expect(reason({"HTTP_IF_NONE_MATCH" => 'W/"v1"'}, etag: "v1")).to eq(:hit)
      expect(reason({"HTTP_IF_NONE_MATCH" => '"v1"'}, etag: "v1")).to eq(:hit)
    end

    it "treats a wildcard as a hit" do
      expect(reason({"HTTP_IF_NONE_MATCH" => "*"}, etag: "v1")).to eq(:hit)
    end

    context "when a variant is given" do
      it "appends the variant to the validator" do
        described = described_class.new(env_for, etag: "doc-7", variant: "approved")
        expect(described.headers.fetch(Hanami::Action::ETAG)).to eq("doc-7.approved")
      end

      it "preserves weak tag syntax" do
        described = described_class.new(env_for, etag: 'W/"doc-7"', variant: "approved")
        expect(described.headers.fetch(Hanami::Action::ETAG)).to eq('W/"doc-7.approved"')
      end

      it "reports an old representation as a representation change" do
        expect(reason({"HTTP_IF_NONE_MATCH" => "doc-7"}, etag: "doc-7", variant: "approved"))
          .to eq(:variant_changed)
      end

      it "reports a different variant as a representation change" do
        expect(reason({"HTTP_IF_NONE_MATCH" => "doc-7.public"}, etag: "doc-7", variant: "approved"))
          .to eq(:variant_changed)
      end

      it "does not validate a different variant" do
        expect(reason({"HTTP_IF_NONE_MATCH" => "doc-7.public"}, etag: "doc-7", variant: "approved"))
          .not_to eq(:hit)
      end
    end

    it "treats an unparseable If-Modified-Since as invalid" do
      expect(reason({"HTTP_IF_MODIFIED_SINCE" => "not a date"}, last_modified: Time.utc(2026, 11, 23)))
        .to eq(:invalid)
    end

    context "when both validators are given" do
      it "gives If-None-Match precedence over If-Modified-Since" do
        headers = {
          "HTTP_IF_NONE_MATCH" => "other",
          "HTTP_IF_MODIFIED_SINCE" => Time.utc(2026, 11, 23).httpdate
        }
        result = reason(headers, etag: "v1", last_modified: Time.utc(2026, 11, 23))
        expect(result).to eq(:mismatch)
      end

      it "uses If-Modified-Since when If-None-Match is absent" do
        headers = {"HTTP_IF_MODIFIED_SINCE" => Time.utc(2026, 11, 23).httpdate}
        result = reason(headers, last_modified: Time.utc(2026, 11, 23))
        expect(result).to eq(:hit)
      end
    end
  end

  describe "#fresh?" do
    it "yields and returns true only on a hit" do
      hit = described_class.new(env_for("HTTP_IF_NONE_MATCH" => "v1"), etag: "v1")
      miss = described_class.new(env_for("HTTP_IF_NONE_MATCH" => "v2"), etag: "v1")

      hit_yielded = false
      miss_yielded = false

      expect(hit.fresh? { hit_yielded = true }).to be(true)
      expect(miss.fresh? { miss_yielded = true }).to be(false)
      expect(hit_yielded).to be(true)
      expect(miss_yielded).to be(false)
    end
  end

  describe "#headers" do
    it "emits Vary for the declared request headers" do
      described = described_class.new(env_for, etag: "v1", vary: ["Authorization", :Accept])
      expect(described.headers.fetch(Hanami::Action::VARY)).to eq("Authorization, Accept")
    end

    it "does not emit Vary when none are declared" do
      described = described_class.new(env_for, etag: "v1")
      expect(described.headers).not_to have_key(Hanami::Action::VARY)
    end
  end
end
