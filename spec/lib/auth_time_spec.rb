# frozen_string_literal: true

require "rails_helper"

describe Doorkeeper::OpenidConnect::AuthTime do
  let(:user) { create :user }

  describe ".token_columns?" do
    it "is true for the migrated test schema" do
      expect(described_class.token_columns?).to be true
    end

    it "is false when the token table predates the migration" do
      allow(Doorkeeper.config.access_token_model)
        .to receive(:column_names).and_return(%w[id resource_owner_id])

      expect(described_class.token_columns?).to be false
    end
  end

  describe ".captured?" do
    it "distinguishes a captured unknown from a legacy row" do
      captured = build :access_token, auth_time: nil, auth_time_captured: true
      legacy = build :access_token, auth_time: nil, auth_time_captured: false

      expect(described_class.captured?(captured)).to be true
      expect(described_class.captured?(legacy)).to be false
    end

    context "when the token table predates the migration" do
      before do
        token = create :access_token, auth_time: 1_000, auth_time_captured: true

        allow(Doorkeeper.config.access_token_model)
          .to receive(:column_names).and_return(%w[id resource_owner_id token])

        @token = token
      end

      it "reads as not captured instead of raising" do
        expect(described_class.captured?(@token)).to be false
        expect(described_class.read(@token)).to be_nil
      end
    end
  end

  describe ".token_attributes_from_refresh" do
    it "carries a captured value forward unchanged" do
      source = build :access_token, auth_time: 1_000, auth_time_captured: true

      expect(described_class.token_attributes_from_refresh(source))
        .to eq(auth_time: 1_000, auth_time_captured: true)
    end

    it "records an explicit unknown for a legacy source" do
      source = build :access_token, auth_time: 1_000, auth_time_captured: false

      expect(described_class.token_attributes_from_refresh(source))
        .to eq(auth_time: nil, auth_time_captured: true)
    end
  end

  describe ".record!" do
    it "does not overwrite an existing capture" do
      token = create :access_token, auth_time: 1_000, auth_time_captured: true

      described_class.record!(token, auth_time: 9_999, auth_time_captured: true)

      expect(token.reload.auth_time).to eq 1_000
    end

    it "is a no-op for empty attributes" do
      token = create :access_token, auth_time: nil, auth_time_captured: false

      expect { described_class.record!(token, {}) }.not_to(change { token.reload.attributes })
    end
  end
end
