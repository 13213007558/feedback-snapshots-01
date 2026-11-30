# frozen_string_literal: true

RSpec.describe OAuth2::TokenRefresher do
  let(:provider) { LocalTokenProvider.rotating }
  let(:initial_token) { provider.issue_token }
  let(:refresher) { described_class.new(initial_token) }

  def request_with_current_credential
    refresher.current.get(LocalTokenProvider::RESOURCE_PATH)
  end

  it "uses the initial credential for requests" do
    request_with_current_credential
    expect(provider.seen_authorizations).to eq(["Bearer local-access-0"])
  end

  it "has no status before the first refresh" do
    expect(refresher.status).to be_nil
    expect(refresher.pending).to be_nil
  end

  context "with a provider that rotates the refresh token" do
    it "stages the refresh without switching the current credential" do
      pending = refresher.refresh

      expect(pending).to be_a(OAuth2::PendingRefresh)
      expect(pending.status).to eq(:pending)
      expect(pending.rotation).to eq(:replaced)
      expect(refresher.current).to equal(initial_token)
    end

    it "keeps sending the old credential until the consumer confirms" do
      refresher.refresh
      request_with_current_credential

      expect(provider.seen_authorizations).to eq(["Bearer local-access-0"])
    end

    it "switches to the rotated credential on confirm" do
      refresher.refresh

      expect(refresher.confirm!).to eq(:replaced)
      expect(refresher.status).to eq(:replaced)
      expect(refresher.current.token).to eq("local-access-1")
      expect(refresher.current.refresh_token).to eq("local-refresh-1")

      request_with_current_credential
      expect(provider.seen_authorizations).to eq(["Bearer local-access-1"])
    end

    it "sends the rotated refresh token on the next refresh" do
      refresher.refresh
      refresher.confirm!
      refresher.refresh

      expect(provider.received_refresh_tokens).to eq(%w[local-refresh-0 local-refresh-1])
    end
  end

  context "with a provider that omits the refresh token" do
    let(:provider) { LocalTokenProvider.non_rotating }

    it "confirms as kept and reuses the original refresh token" do
      pending = refresher.refresh

      expect(pending.rotation).to eq(:kept)
      expect(refresher.confirm!).to eq(:kept)
      expect(refresher.status).to eq(:kept)
      expect(refresher.current.token).to eq("local-access-1")
      expect(refresher.current.refresh_token).to eq("local-refresh-0")

      request_with_current_credential
      expect(provider.seen_authorizations).to eq(["Bearer local-access-1"])
    end

    it "reuses the original refresh token on the next refresh" do
      refresher.refresh
      refresher.confirm!
      refresher.refresh

      expect(provider.received_refresh_tokens).to eq(%w[local-refresh-0 local-refresh-0])
    end
  end

  context "when the consumer does not confirm the staged result" do
    it "rejects as unconfirmed and keeps the previous credential active" do
      refresher.refresh

      expect(refresher.reject!).to eq(:unconfirmed)
      expect(refresher.status).to eq(:unconfirmed)
      expect(refresher.current).to equal(initial_token)

      request_with_current_credential
      expect(provider.seen_authorizations).to eq(["Bearer local-access-0"])
    end

    it "allows a fresh refresh after a rejection" do
      refresher.refresh
      refresher.reject!

      expect(refresher.refresh).to be_a(OAuth2::PendingRefresh)
    end
  end

  describe "state guards" do
    it "raises when confirming or rejecting without a staged refresh" do
      expect { refresher.confirm! }.to raise_error(RuntimeError, /no pending refresh/)
      expect { refresher.reject! }.to raise_error(RuntimeError, /no pending refresh/)
    end

    it "raises when staging a second refresh before deciding the first" do
      refresher.refresh
      expect { refresher.refresh }.to raise_error(RuntimeError, /undecided refresh/)
    end
  end

  describe "the plain AccessToken#refresh interface" do
    it "still returns a new AccessToken immediately" do
      refreshed = initial_token.refresh

      expect(refreshed).to be_a(OAuth2::AccessToken)
      expect(refreshed.token).to eq("local-access-1")
      expect(refreshed.refresh_token).to eq("local-refresh-1")
    end
  end
end
