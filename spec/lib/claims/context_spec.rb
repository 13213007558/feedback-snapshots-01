# frozen_string_literal: true

require "rails_helper"

describe Doorkeeper::OpenidConnect::Claims::Context do
  let(:access_token) { create :access_token, scopes: "openid" }

  describe "#initialize" do
    it "symbolizes the response and freezes the instance" do
      context = described_class.new("user_info", access_token)

      expect(context.response).to eq :user_info
      expect(context).to be_frozen
    end

    it "exposes the authorizing access token" do
      expect(described_class.new(:id_token, access_token).access_token).to eq access_token
    end
  end

  describe "#id_token? / #user_info?" do
    it "identifies the ID Token release target" do
      context = described_class.new(:id_token, access_token)

      expect(context.id_token?).to eq true
      expect(context.user_info?).to eq false
    end

    it "identifies the UserInfo release target" do
      context = described_class.new(:user_info, access_token)

      expect(context.user_info?).to eq true
      expect(context.id_token?).to eq false
    end
  end

  describe "#==" do
    it "is equal for the same release target and access token object" do
      expect(described_class.new(:id_token, access_token))
        .to eq(described_class.new(:id_token, access_token))
    end

    it "is not equal across release targets or access tokens" do
      other_token = create :access_token, scopes: "openid"

      expect(described_class.new(:id_token, access_token))
        .not_to eq(described_class.new(:user_info, access_token))
      expect(described_class.new(:id_token, access_token))
        .not_to eq(described_class.new(:id_token, other_token))
    end
  end
end
