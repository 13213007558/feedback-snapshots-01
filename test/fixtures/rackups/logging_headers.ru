# Answers GET / with two Set-Cookie response headers (a same-name,
# multi-value header) and echoes the request's X-Request-Id, so logging
# tests can check the header representation in both directions. Excon's
# response parser joins repeated response fields into one value and keeps
# the individual cookies in the response's :cookies list.
app = lambda do |env|
  headers = {
    'content-type' => 'text/plain',
    'Set-Cookie' => ['a=1', 'b=2'],
    'X-Echo-Request-Id' => env['HTTP_X_REQUEST_ID'].to_s
  }
  [200, headers, ['ok']]
end

run app
