# frozen_string_literal: true

require "rails_helper"

# Acceptance scenario for release-target-aware claims.
#
# Contact details live in a dedicated directory the application may only call
# for an approved UserInfo request. ID Token issuance keeps returning the
# claims it needs without ever touching that directory. The scope gate stays
# in place as the first check; the release context decides the second one.
#
# The two local requests are interleaved: the ID-Token-only request completes
# while the UserInfo request is still inside its directory callback. A
# recording callback proves which request read the contact material, which
# fields each channel emitted, and on which channel a transient directory
# failure surfaced.
describe "Contact claims and the claims release context", type: :request do
  # Defined as anonymous classes and exposed with `stub_const` so the
  # stand-ins do not leak constants into the suite.
  contact_lookup_error = Class.new(StandardError)

  # Stand-in for the dedicated contact data source. Every read is recorded
  # with the release channel that triggered it, so the examples can assert
  # exactly which request reached the directory and what it got back.
  contact_directory = Class.new do
    class << self
      def reset!(fail_next: false)
        @fail_next = fail_next
        @calls = []
      end

      attr_reader :calls

      def lookup(user_id, channel)
        if @fail_next
          @fail_next = false
          error = ContactLookupError.new("directory temporarily unavailable")
          @calls << { user_id: user_id, channel: channel, status: :failure, error: error.message }
          raise error
        end

        contact = {
          email: "user-#{user_id}@contacts.example.com",
          phone_number: "+1-555-0100-#{user_id}",
        }
        @calls << { user_id: user_id, channel: channel, status: :success, fields: contact.keys }
        contact
      end
    end
  end

  let(:application) { create :application }
  let(:user) { create :user, name: "Joe" }

  let(:contacts_token) do
    create :access_token, application: application, resource_owner_id: user.id, scopes: "openid contacts"
  end

  before do
    stub_const("ContactLookupError", contact_lookup_error)
    stub_const("ContactDirectory", contact_directory)
    ContactDirectory.reset!

    Doorkeeper.configure do
      optional_scopes :openid, :contacts
      grant_flows %w[password]

      resource_owner_from_credentials do
        User.find_by(id: params[:user_id])
      end
    end

    Doorkeeper::OpenidConnect.configure do
      issuer "dummy"

      signing_key <<~RSA_PRIVATE_KEY
        -----BEGIN RSA PRIVATE KEY-----
        MIIEpgIBAAKCAQEAsjdnSA6UWUQQHf6BLIkIEUhMRNBJC1NN/pFt1EJmEiI88GS0
        ceROO5B5Ooo9Y3QOWJ/n+u1uwTHBz0HCTN4wgArWd1TcqB5GQzQRP4eYnWyPfi4C
        feqAHzQp+v4VwbcK0LW4FqtW5D0dtrFtI281FDxLhARzkhU2y7fuYhL8fVw5rUhE
        8uwvHRZ5CEZyxf7BSHxIvOZAAymhuzNLATt2DGkDInU1BmF75tEtBJAVLzWG/j4L
        PZh1EpSdfezqaXQlcy9PJi916UzTl0P7Yy+ulOdUsMlB6yo8qKTY1+AbZ5jzneHb
        GDU/O8QjYvii1WDmJ60t0jXicmOkGrOhruOptwIDAQABAoIBAQChYNwMeu9IugJi
        NsEf4+JDTBWMRpOuRrwcpfIvQAUPrKNEB90COPvCoju0j9OxCDmpdPtq1K/zD6xx
        khlw485FVAsKufSp4+g6GJ75yT6gZtq1JtKo1L06BFFzb7uh069eeP7+wB6JxPHw
        KlAqwxvsfADhxeolQUKCTMb3Vjv/Aw2cO/nn6RAOeftw2aDmFy8Xl+oTUtSxyib0
        YCdU9cK8MxsxDdmowwHp04xRTm/wfG5hLEn7HMz1PP86iP9BiFsCqTId9dxEUTS1
        K+VAt9FbxRAq5JlBocxUMHNxLigb94Ca2FOMR7F6l/tronLfHD801YoObF0fN9qW
        Cgw4aTO5AoGBAOR79hiZVM7/l1cBid7hKSeMWKUZ/nrwJsVfNpu1H9xt9uDu+79U
        mcGfM7pm7L2qCNGg7eeWBHq2CVg/XQacRNtcTlomFrw4tDXUkFN1hE56t1iaTs9m
        dN9IDr6jFgf6UaoOxxoPT9Q1ZtO46l043Nzrkoz8cBEBaBY20bUDwCYjAoGBAMet
        tt1ImGF1cx153KbOfjl8v54VYUVkmRNZTa1E821nL/EMpoONSqJmRVsX7grLyPL1
        QyZe245NOvn63YM0ng0rn2osoKsMVJwYBEYjHL61iF6dPtW5p8FIs7auRnC3NrG0
        XxHATZ4xhHD0iIn14iXh0XIhUVk+nGktHU1gbmVdAoGBANniwKdqqS6RHKBTDkgm
        Dhnxw6MGa+CO3VpA1xGboxuRHeoY3KfzpIC5MhojBsZDvQ8zWUwMio7+w2CNZEfm
        g99wYiOjyPCLXocrAssj+Rzh97AdzuQHf5Jh4/W2Dk9jTbdPSl02ltj2Z+2lnJFz
        pWNjnqimHrSI09rDQi5NulJjAoGBAImquujVpDmNQFCSNA7NTzlTSMk09FtjgCZW
        67cKUsqa2fLXRfZs84gD+s1TMks/NMxNTH6n57e0h3TSAOb04AM0kDQjkKJdXfhA
        lrHEg4z4m4yf3TJ9Tat09HJ+tRIBPzRFp0YVz23Btg4qifiUDdcQWdbWIb/l6vCY
        qhsu4O4BAoGBANbceYSDYRdT7a5QjJGibkC90Z3vFe4rDTBgZWg7xG0cpSU4JNg7
        SFR3PjWQyCg7aGGXiooCM38YQruACTj0IFub24MFRA4ZTXvrACvpsVokJlQiG0Z4
        tuQKYki41JvYqPobcq/rLE/AM7PKJftW35nqFuj0MrsUwPacaVwKBf5J
        -----END RSA PRIVATE KEY-----
      RSA_PRIVATE_KEY

      resource_owner_from_access_token do |access_token|
        User.find_by(id: access_token.resource_owner_id)
      end

      subject do |resource_owner|
        resource_owner.id
      end

      claims do
        # A claim the ID Token always needs. It never touches the directory.
        claim(:name, scope: :openid, response: %i[id_token user_info]) do |resource_owner|
          resource_owner.name
        end

        # Contact claims share one directory read per UserInfo response, so
        # the recording callback shows a single read carrying both fields.
        # The ID Token receives locally available fallbacks.
        contact_cache = {}

        %i[email phone_number].each do |field|
          claim(field, scope: :contacts, response: %i[id_token user_info]) do |resource_owner, _scopes, token, context|
            if context.user_info?
              contact = contact_cache[token] ||=
                ContactDirectory.lookup(resource_owner.id, context.response)
              contact.fetch(field)
            else
              "local-#{field}"
            end
          end
        end
      end
    end
  end

  def issue_id_token!(scope)
    post "/oauth/token", params: {
      grant_type: "password",
      scope: scope,
      user_id: user.id,
      client_id: application.uid,
      client_secret: application.plaintext_secret,
    }

    expect(response).to have_http_status(:ok)
    JSON.parse(response.body).fetch("id_token")
  end

  def decode(jwt)
    JWT.decode(jwt, Doorkeeper::OpenidConnect.signing_key.keypair, true,
               algorithms: [Doorkeeper::OpenidConnect.signing_algorithm.to_s]).first
  end

  describe "interleaved ID Token and approved UserInfo requests" do
    it "reads contact data only for UserInfo and reports each channel's fields" do
      # 1. The ID-Token-only request completes first.
      id_token_claims = decode(issue_id_token!("openid"))

      expect(id_token_claims.fetch("name")).to eq "Joe"
      expect(id_token_claims).not_to have_key("email")
      expect(id_token_claims).not_to have_key("phone_number")
      expect(ContactDirectory.calls).to eq([])

      # 2. The approved request reaches UserInfo; while its directory lookup
      #    is still unresolved, a second ID-Token-only request completes on a
      #    separate session. The ID Token must ignore the directory even
      #    though the UserInfo request is mid-flight.
      interleaved_id_claims = nil
      observations = []

      allow(ContactDirectory).to receive(:lookup).and_wrap_original do |lookup, user_id, channel|
        observations << [:user_info_entered, channel]

        id_session = open_session
        id_session.post "/oauth/token", params: {
          grant_type: "password",
          scope: "openid",
          user_id: user.id,
          client_id: application.uid,
          client_secret: application.plaintext_secret,
        }

        expect(id_session.response.status).to eq 200
        interleaved_id_claims = decode(JSON.parse(id_session.response.body).fetch("id_token"))
        observations << [:id_token_completed, ContactDirectory.calls.dup]

        lookup.call(user_id, channel)
      end

      get "/oauth/userinfo", params: { access_token: contacts_token.token }

      expect(response).to have_http_status(:ok)
      expect(JSON.parse(response.body)).to eq(
        "sub" => user.id.to_s,
        "name" => "Joe",
        "email" => "user-#{user.id}@contacts.example.com",
        "phone_number" => "+1-555-0100-#{user.id}",
      )

      # The ID Token that completed inside the UserInfo lookup came from the
      # other channel: essential claims only, and the directory stayed
      # untouched at that moment.
      expect(interleaved_id_claims.fetch("name")).to eq "Joe"
      expect(interleaved_id_claims).not_to have_key("email")
      expect(interleaved_id_claims).not_to have_key("phone_number")
      expect(observations).to eq([
        [:user_info_entered, :user_info],
        [:id_token_completed, []],
      ])

      # Exactly one directory read in total, triggered by the UserInfo
      # request, and it lists the fields that were actually emitted.
      expect(ContactDirectory.calls).to eq([
        {
          user_id: user.id,
          channel: :user_info,
          status: :success,
          fields: %i[email phone_number],
        },
      ])
    end

    it "keeps the ID Token on local data even when its scope grants contacts" do
      scoped_claims = decode(issue_id_token!("openid contacts"))

      expect(scoped_claims.fetch("email")).to eq "local-email"
      expect(scoped_claims.fetch("phone_number")).to eq "local-phone_number"
      expect(ContactDirectory.calls).to eq([])
    end

    it "skips the directory and the contact claims for UserInfo without the contacts scope" do
      token = create :access_token, application: application, resource_owner_id: user.id, scopes: "openid"

      get "/oauth/userinfo", params: { access_token: token.token }

      expect(response).to have_http_status(:ok)
      expect(JSON.parse(response.body)).to eq("sub" => user.id.to_s, "name" => "Joe")
      expect(ContactDirectory.calls).to eq([])
    end
  end

  describe "a transient contact-source failure" do
    before { ContactDirectory.reset!(fail_next: true) }

    it "keeps ID Token issuance working and records the failure on the UserInfo channel" do
      # The ID Token request never touches the source, so it is unaffected.
      id_token_claims = decode(issue_id_token!("openid contacts"))

      expect(id_token_claims.fetch("email")).to eq "local-email"
      expect(id_token_claims.fetch("phone_number")).to eq "local-phone_number"
      expect(ContactDirectory.calls).to eq([])

      # The approved UserInfo request is the channel that observes the
      # failure, and the record names that channel.
      expect do
        get "/oauth/userinfo", params: { access_token: contacts_token.token }
      end.to raise_error(ContactLookupError, /temporarily unavailable/)

      expect(ContactDirectory.calls).to eq([
        {
          user_id: user.id,
          channel: :user_info,
          status: :failure,
          error: "directory temporarily unavailable",
        },
      ])
    end
  end
end
