# frozen_string_literal: true

require 'rack'
require 'rack/utils'

# Local Rack application modelling the partner recovery transport.
#
# Routes:
#   POST /partners/recovery            -> 307 Location: intake (relative ref)
#   POST /partners/intake              -> 303 Location: result (relative ref)
#   GET  /partners/result?case=...     -> 200 confirmation page
#
# The app only knows what arrives inside `env` on each call. Every observed
# request is appended to `observations`; that array is the application-side
# evidence. How the *test client* chooses to build the next request lives in
# the spec, not here.
class PartnerRecoveryApp
  # One record per request the application actually received. These values are
  # read straight from the Rack env while handling the call.
  Observation = Struct.new(:seq, :method, :path, :query, :content_type,
                           :content_length, :raw_body, :params, :referer,
                           keyword_init: true)

  CONFIRMATION_COPY = '恢复申请已受理，确认编号 PR-7781。请保留该编号用于后续查询。'

  def initialize
    @observations = []
    @seq = 0
  end

  attr_reader :observations

  def call(env)
    request = Rack::Request.new(env)
    raw_body = read_raw_body(env)
    params = request.POST
    params = request.GET if params.empty? && request.request_method == 'GET'

    @observations << Observation.new(
      seq: @seq += 1,
      method: request.request_method,
      path: request.path_info,
      query: request.query_string,
      content_type: env['CONTENT_TYPE'],
      content_length: env['CONTENT_LENGTH'],
      raw_body: raw_body,
      params: params,
      referer: env['HTTP_REFERER']
    )

    route(request)
  end

  private

  # Capture the bytes on the wire before any form parsing touches the input.
  def read_raw_body(env)
    input = env['rack.input']
    return '' unless input
    input.rewind if input.respond_to?(:rewind)
    body = input.read
    input.rewind if input.respond_to?(:rewind)
    body.to_s
  end

  def route(request)
    case request.path_info
    when '/partners/recovery' then entry(request)
    when '/partners/intake' then intake(request)
    when '/partners/result' then result(request)
    else [404, {'content-type' => 'text/plain;charset=utf-8'}, ['not found']]
    end
  end

  # Original entry: a state-changing submission. 307 Temporary Redirect must
  # make the client replay the same method and body at the intake entry.
  def entry(request)
    return method_not_allowed(['POST']) unless request.post?

    [307, {'location' => 'intake', 'content-type' => 'text/plain;charset=utf-8'},
     ['307 Temporary Redirect -> intake']]
  end

  # Acceptance entry: reached by the replayed POST. 303 See Other turns the
  # next hop into a GET and drops the submission body.
  def intake(request)
    return method_not_allowed(['POST']) unless request.post?

    [303, {'location' => "result?case=#{request.params['case_ref']}",
           'content-type' => 'text/html;charset=utf-8'},
     [confirmation_html]]
  end

  # Read-only result page. Only a GET should ever arrive here.
  def result(request)
    return method_not_allowed(['GET']) unless request.get?

    [200, {'content-type' => 'text/html;charset=utf-8'},
     [confirmation_html]]
  end

  def method_not_allowed(allowed)
    [405, {'allow' => allowed.join(', '), 'content-type' => 'text/plain;charset=utf-8'},
     ["method not allowed; allowed: #{allowed.join(', ')}"]]
  end

  def confirmation_html
    "<!doctype html><html><body><p id=\"confirmation\">#{CONFIRMATION_COPY}</p></body></html>"
  end
end
