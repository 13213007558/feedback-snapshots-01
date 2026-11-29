# frozen_string_literal: true

ENV['MT_NO_PLUGINS'] = '1'

require 'minitest/autorun'
require 'uri'
require 'rack/test'
require_relative 'partner_recovery_app'

# Executable transport acceptance for the partner recovery flow.
#
# Two evidence streams are kept strictly separate:
#   * PartnerRecoveryApp#observations -> what the application itself observed
#     in the Rack env on each call (method, raw body, parsed params, ...).
#   * client_transitions -> what the Rack::Test client used to *construct* the
#     next request (status, the relative Location as emitted, the RFC 7231
#     resolved target, the verb/body the client decided to send).
class PartnerRecoveryAcceptanceTest < Minitest::Test
  include Rack::Test::Methods

  BASE_URL = 'http://example.org'

  # Fictional but realistic form contents for a partner recovery submission.
  FORM = {
    'case_ref' => 'PR-7781',
    'partner_id' => 'P-51023',
    'contact_name' => '林小满',
    'contact_email' => 'xiaoman.lin@example.test',
    'reason' => '合作方账号恢复'
  }.freeze

  # Raw body as Rack::Test encodes the urlencoded form hash.
  RAW_BODY = URI.encode_www_form(FORM)

  Transition = Struct.new(:hop, :status, :location_header, :resolved_target,
                          :next_method, :next_body_present, :referer_sent,
                          keyword_init: true)

  def app
    @app ||= PartnerRecoveryApp.new
  end

  # Mirror exactly what Rack::Test::Session#follow_redirect! does to resolve a
  # Location (lib/rack/test.rb: URI.parse(last_request.url) +
  # URI.parse(location)). This is client-side resolution of a relative ref.
  def resolve(location_header)
    (URI.parse(last_request.url) + URI.parse(location_header)).to_s
  end

  # Read the bytes the client would actually put on the next request, leaving
  # the input rewound so follow_redirect! can still replay it afterwards.
  def peek_request_body
    input = last_request.body
    return '' unless input.respond_to?(:rewind)
    input.rewind
    body = input.read
    input.rewind
    body
  end

  # Client-side record of one redirect: capture the promise emitted by the app
  # together with the verb/body the client will use for the following request.
  def record_transition(hop)
    replayable = last_response.status == 307
    Transition.new(
      hop: hop,
      status: last_response.status,
      location_header: last_response.headers['location'],
      resolved_target: resolve(last_response.headers['location']),
      next_method: replayable ? last_request.request_method : 'GET',
      next_body_present: replayable && !peek_request_body.empty?,
      referer_sent: last_request.url
    )
  end

  def test_full_chain_preserves_post_on_307_then_switches_to_get_on_303
    post '/partners/recovery', FORM
    transition_one = record_transition(1)
    follow_redirect!

    transition_two = record_transition(2)
    # The 303 already carries the same confirmation copy before we follow it.
    assert_includes last_response.body, PartnerRecoveryApp::CONFIRMATION_COPY
    follow_redirect!

    observations = app.observations

    # --- Application-side evidence: exactly three requests were received. ---
    assert_equal 3, observations.size

    # Hop 1: original submission semantics kept intact.
    first = observations[0]
    assert_equal 'POST', first.method
    assert_equal '/partners/recovery', first.path
    assert_equal RAW_BODY, first.raw_body
    assert_equal FORM, first.params
    assert_equal 'application/x-www-form-urlencoded', first.content_type
    assert_equal RAW_BODY.bytesize.to_s, first.content_length
    assert_nil first.referer

    # Hop 2: 307 replayed the same POST, body and content headers.
    second = observations[1]
    assert_equal 'POST', second.method
    assert_equal '/partners/intake', second.path
    assert_equal RAW_BODY, second.raw_body
    assert_equal FORM, second.params
    assert_equal first.content_type, second.content_type
    assert_equal first.content_length, second.content_length
    assert_equal "#{BASE_URL}/partners/recovery", second.referer

    # Hop 3: 303 became a read request with no body and only query params.
    third = observations[2]
    assert_equal 'GET', third.method
    assert_equal '/partners/result', third.path
    assert_equal '', third.raw_body
    assert_equal 'case=PR-7781', third.query
    assert_equal({'case' => 'PR-7781'}, third.params)
    assert_equal "#{BASE_URL}/partners/intake", third.referer

    # --- Client-side evidence: relative Location resolved per RFC 7231. ---
    assert_equal 307, transition_one.status
    assert_equal 'intake', transition_one.location_header
    assert_equal "#{BASE_URL}/partners/intake", transition_one.resolved_target
    assert_equal 'POST', transition_one.next_method
    assert transition_one.next_body_present

    assert_equal 303, transition_two.status
    assert_equal 'result?case=PR-7781', transition_two.location_header
    assert_equal "#{BASE_URL}/partners/result?case=PR-7781", transition_two.resolved_target
    assert_equal 'GET', transition_two.next_method
    refute transition_two.next_body_present

    # Terminal page shows the shared confirmation copy.
    assert_equal 200, last_response.status
    assert_includes last_response.body, PartnerRecoveryApp::CONFIRMATION_COPY
  end

  def test_chain_stopped_before_second_hop_ends_on_303_with_same_copy
    post '/partners/recovery', FORM
    follow_redirect!

    # Stop here: do not follow the 303. The client holds the redirect promise.
    stopped = record_transition(2)
    observations = app.observations

    # The application only ever received the two POSTs, never a GET on result.
    assert_equal 2, observations.size
    assert_equal %w[POST POST], observations.map(&:method)
    assert_equal ['/partners/recovery', '/partners/intake'], observations.map(&:path)
    refute observations.any? { |entry| entry.path == '/partners/result' }

    assert_equal 303, last_response.status
    assert_equal 'GET', stopped.next_method
    refute stopped.next_body_present
    assert_equal "#{BASE_URL}/partners/result?case=PR-7781", stopped.resolved_target

    # Both chain endings display the same confirmation wording.
    assert_includes last_response.body, PartnerRecoveryApp::CONFIRMATION_COPY
  end

  def test_entry_guards_reject_verbs_that_break_submission_semantics
    get '/partners/recovery'
    assert_equal 405, last_response.status
    assert_equal 'POST', last_response.headers['allow']

    get '/partners/intake'
    assert_equal 405, last_response.status
    assert_equal 'POST', last_response.headers['allow']

    post '/partners/result', FORM
    assert_equal 405, last_response.status
    assert_equal 'GET', last_response.headers['allow']
  end
end
