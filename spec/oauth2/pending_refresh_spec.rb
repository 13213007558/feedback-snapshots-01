# frozen_string_literal: true

RSpec.describe OAuth2::PendingRefresh do
  subject(:pending_refresh) { described_class.new(previous: previous, candidate: candidate) }

  let(:client) { OAuth2::Client.new("id", "secret", site: "https://example.com") }
  let(:previous) { OAuth2::AccessToken.new(client, "old-access", refresh_token: "old-refresh") }
  let(:candidate) { OAuth2::AccessToken.new(client, "new-access", refresh_token: candidate_refresh_token) }
  let(:candidate_refresh_token) { "new-refresh" }

  it "starts out pending" do
    expect(pending_refresh.status).to eq(:pending)
    expect(pending_refresh).to be_pending
    expect(pending_refresh).not_to be_confirmed
  end

  context "when the provider rotated the refresh token" do
    it "reports replacement as the rotation outcome" do
      expect(pending_refresh.rotation).to eq(:replaced)
    end

    it "confirms as replaced and returns the candidate" do
      expect(pending_refresh.confirm!).to equal(candidate)
      expect(pending_refresh.status).to eq(:replaced)
      expect(pending_refresh).to be_confirmed
    end
  end

  context "when the provider kept the refresh token" do
    let(:candidate_refresh_token) { "old-refresh" }

    it "reports keeping as the rotation outcome" do
      expect(pending_refresh.rotation).to eq(:kept)
    end

    it "confirms as kept and returns the candidate" do
      expect(pending_refresh.confirm!).to equal(candidate)
      expect(pending_refresh.status).to eq(:kept)
      expect(pending_refresh).to be_confirmed
    end
  end

  context "when the candidate carries no refresh token" do
    let(:candidate_refresh_token) { nil }

    it "reports keeping as the rotation outcome" do
      expect(pending_refresh.rotation).to eq(:kept)
    end
  end

  context "when the consumer does not confirm" do
    it "rejects as unconfirmed and returns the previous credential" do
      expect(pending_refresh.reject!).to equal(previous)
      expect(pending_refresh.status).to eq(:unconfirmed)
      expect(pending_refresh).not_to be_confirmed
    end
  end

  context "when a decision was already made" do
    it "raises on a second decision" do
      pending_refresh.confirm!
      expect { pending_refresh.confirm! }.to raise_error(RuntimeError, /already decided: replaced/)
      expect { pending_refresh.reject! }.to raise_error(RuntimeError, /already decided: replaced/)
    end
  end
end
