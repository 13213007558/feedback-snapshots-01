require_relative '../../spec_helper'

describe 'session cookie isolation' do
  def new_session
    Rack::Test::Session.new(Rack::Test::FAKE_APP)
  end

  def issued_cookie_pairs(session)
    pairs = []
    session.hops.each do |hop|
      hop.set_cookies.each do |set_cookie|
        pairs << Rack::Test::Hop.cookie_pair(set_cookie)
      end
    end
    pairs
  end

  def login(session, path)
    session.get path
    session.follow_redirect!
    session
  end

  it 'records the sent Cookie header and received Set-Cookie headers for each hop' do
    alice = new_session
    alice.hops.must_equal []

    login(alice, '/login/alice')

    hops = alice.hops
    hops.length.must_equal 2

    hops[0].request_method.must_equal 'GET'
    hops[0].url.must_equal 'http://example.org/login/alice'
    hops[0].response_status.must_equal 302
    hops[0].sent_cookies.must_equal({})
    hops[0].set_cookies.must_equal ['session=alice-token-1; path=/']

    hops[1].request_method.must_equal 'GET'
    hops[1].url.must_equal 'http://example.org/login/landing'
    hops[1].response_status.must_equal 200
    hops[1].sent_cookies.must_equal('session' => 'alice-token-1')
    hops[1].set_cookies.must_equal ['session=alice-token-2; path=/']
  end

  it 'proves two sessions independent when a trusted redirect rotates the cookie' do
    alice = login(new_session, '/login/alice')
    bob = login(new_session, '/login/bob')

    # The other session still requests with its original identity after
    # the first session's cookie was rotated by the trusted redirect.
    bob.get '/whoami'
    bob.last_response.body.must_equal 'bob'
    alice.get '/whoami'
    alice.last_response.body.must_equal 'alice'

    alice.cookie_isolated_from?(bob).must_equal true
    bob.cookie_isolated_from?(alice).must_equal true
    alice.cookie_sharing_evidence(bob).must_equal []
    bob.cookie_sharing_evidence(alice).must_equal []

    # Per-hop ownership: every cookie a session sent was issued to that
    # same session by the application, hop by hop.
    {alice => issued_cookie_pairs(alice), bob => issued_cookie_pairs(bob)}.each do |session, issued|
      session.hops.each do |hop|
        hop.sent_cookies.each do |name, value|
          issued.must_include "#{name}=#{value}"
        end
      end
    end

    # The rotated cookie belongs to its own session only.
    alice.hops[2].sent_cookies.must_equal('session' => 'alice-token-2')
    bob.hops[2].sent_cookies.must_equal('session' => 'bob-token-2')
  end

  it 'detects when a session sends a cookie issued to another session' do
    alice = login(new_session, '/login/alice')
    bob = login(new_session, '/login/bob')

    # Simulate a leaked cookie: alice's session sends bob's rotated cookie.
    alice.set_cookie 'session=bob-token-2; path=/'
    alice.get '/whoami'
    alice.last_response.body.must_equal 'bob'

    evidence = alice.cookie_sharing_evidence(bob)
    evidence.must_equal [{hop: 2, cookie: 'session=bob-token-2'}]
    alice.cookie_isolated_from?(bob).must_equal false

    # bob never sent a cookie issued to alice, so evidence is one-sided.
    bob.cookie_sharing_evidence(alice).must_equal []
  end
end
