# frozen_string_literal: true

require "rails_helper"

describe Doorkeeper::OpenidConnect::UserInfo do
  subject { described_class.new token }

  let(:user) { create :user, name: "Joe" }
  let(:token) { create :access_token, resource_owner_id: user.id, scopes: scopes }
  let(:scopes) { "openid" }

  describe "#claims" do
    it "returns all accessible claims" do
      expect(subject.claims).to eq({
        sub: user.id.to_s,
        created_at: user.created_at.to_i,
        variable_name: "openid-name",
        token_id: token.id,
        both_responses: "both",
        user_info_response: "user_info",
      })
    end

    context "with a grant for the profile scopes" do
      let(:scopes) { "openid profile" }

      it "returns additional profile claims" do
        expect(subject.claims).to eq({
          sub: user.id.to_s,
          name: "Joe",
          created_at: user.created_at.to_i,
          updated_at: user.updated_at.to_i,
          variable_name: "profile-name",
          token_id: token.id,
          both_responses: "both",
          user_info_response: "user_info",
        })
      end
    end

    context "with a claim assigned to multiple scopes" do
      before do
        Doorkeeper::OpenidConnect.configure do
          resource_owner_from_access_token do |access_token|
            User.find_by(id: access_token.resource_owner_id)
          end

          subject do |resource_owner|
            resource_owner.id
          end

          claims do
            claim(:nickname, scope: [:profile, :all_data], response: [:user_info]) { |user| user.name }
          end
        end
      end

      context "when the token grants the first scope" do
        let(:scopes) { "openid profile" }

        it "returns the claim" do
          expect(subject.claims[:nickname]).to eq user.name
        end
      end

      context "when the token grants the second scope" do
        let(:scopes) { "openid all_data" }

        it "returns the claim" do
          expect(subject.claims[:nickname]).to eq user.name
        end
      end

      context "when the token grants none of the listed scopes" do
        let(:scopes) { "openid email" }

        it "omits the claim" do
          expect(subject.claims).not_to have_key(:nickname)
        end
      end
    end

    context "with a claim configured with a string response value" do
      before do
        Doorkeeper::OpenidConnect.configure do
          resource_owner_from_access_token do |access_token|
            User.find_by(id: access_token.resource_owner_id)
          end

          subject do |resource_owner|
            resource_owner.id
          end

          claims do
            claim(:nickname, scope: :openid, response: ["user_info"]) { |user| user.name }
          end
        end
      end

      it "still dispatches the claim for the user_info response" do
        expect(subject.claims[:nickname]).to eq user.name
      end
    end

    context "with a generator that reads the release context" do
      it "passes a UserInfo release context as the fourth block argument" do
        observed_contexts = []

        Doorkeeper::OpenidConnect.configure do
          resource_owner_from_access_token do |access_token|
            User.find_by(id: access_token.resource_owner_id)
          end

          subject do |resource_owner|
            resource_owner.id
          end

          claims do
            claim(:nickname, scope: :openid, response: %i[id_token user_info]) do |_user, _scopes, _token, context|
              observed_contexts << context
              context.user_info? ? "from-user-info" : "from-id-token"
            end
          end
        end

        expect(subject.claims[:nickname]).to eq "from-user-info"
        expect(observed_contexts).to contain_exactly(
          have_attributes(response: :user_info, access_token: token),
        )
        expect(observed_contexts.first).to be_user_info
      end

      it "calls a block with an optional fourth parameter and no rest parameter with the context" do
        observed_context = nil

        Doorkeeper::OpenidConnect.configure do
          resource_owner_from_access_token do |access_token|
            User.find_by(id: access_token.resource_owner_id)
          end

          subject do |resource_owner|
            resource_owner.id
          end

          claims do
            claim(:nickname, scope: :openid) do |_user, _scopes, _token, context = nil|
              observed_context = context
              "observed"
            end
          end
        end

        expect(subject.claims[:nickname]).to eq "observed"
        expect(observed_context).to be_user_info
      end
    end

    it "keeps calling fixed-arity generators without the context argument" do
      received_arguments = nil

      Doorkeeper::OpenidConnect.configure do
        resource_owner_from_access_token do |access_token|
          User.find_by(id: access_token.resource_owner_id)
        end

        subject do |resource_owner|
          resource_owner.id
        end

        claims do
          claim(:nickname, scope: :openid) do |user, scopes, access_token|
            received_arguments = [user, scopes, access_token]
            user.name
          end
        end
      end

      expect(subject.claims[:nickname]).to eq user.name
      expect(received_arguments).to eq [user, token.scopes, token]
    end

    it "keeps a bare rest-parameter generator on the original three arguments" do
      received_arguments = nil

      Doorkeeper::OpenidConnect.configure do
        resource_owner_from_access_token do |access_token|
          User.find_by(id: access_token.resource_owner_id)
        end

        subject do |resource_owner|
          resource_owner.id
        end

        claims do
          claim(:nickname, scope: :openid) do |*arguments|
            received_arguments = arguments
            arguments.first.name
          end
        end
      end

      expect(subject.claims[:nickname]).to eq user.name
      expect(received_arguments.map(&:class)).to eq(
        [User, Doorkeeper::OAuth::Scopes, Doorkeeper::AccessToken],
      )
    end

    it "resolves the resource owner only once per response" do
      call_count = 0
      Doorkeeper::OpenidConnect.configure do
        resource_owner_from_access_token do |access_token|
          call_count += 1
          User.find_by(id: access_token.resource_owner_id)
        end

        subject do |resource_owner|
          resource_owner.id
        end

        claims do
          claim(:nickname, scope: :openid, response: [:user_info]) { |user| user.name }
        end
      end

      subject.claims

      expect(call_count).to eq 1
    end

    context "when a custom claim collides with the protected sub claim" do
      before do
        Doorkeeper::OpenidConnect.configure do
          resource_owner_from_access_token do |access_token|
            User.find_by(id: access_token.resource_owner_id)
          end

          subject do |resource_owner|
            resource_owner.id
          end

          claims do
            claim(:sub, scope: :openid, response: [:user_info]) { "SPOOFED-SUB" }
          end
        end
      end

      it "does not let a custom claim override the canonical subject" do
        expect(subject.claims[:sub]).to eq user.id.to_s
      end
    end
  end

  # Stubs the claim source so the example can feed #as_json blank claims directly.
  # rubocop:disable RSpec/SubjectStub
  describe "#as_json" do
    it "returns claims with nil values and empty strings removed" do
      allow(subject).to receive(:claims).and_return({
        nil: nil,
        empty: "",
        blank: " ",
      })

      expect(subject.as_json).to eq({
        blank: " ",
      })
    end
  end
  # rubocop:enable RSpec/SubjectStub
end
