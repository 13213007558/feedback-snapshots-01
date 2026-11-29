# Restricted diagnostics

`SecureHeaders::Diagnostics` is a read-only reporting layer for support tools.
It answers "what did SecureHeaders do to this response?" without exposing
secrets or requiring a customer to send a full header dump.

The middleware records diagnostics on every request, under the Rack env key
`secure_headers_diagnostics`. The recorded report contains:

- the request scheme and path (no query string);
- whether response generation completed, and if not, the exception class;
- the clear-site-data scope;
- a per-cookie list of cookie names and protection attributes.

Cookie values are never copied into a report. Only cookie names and the
presence of the `Secure`, `HttpOnly` and `SameSite` attributes are recorded.

## Clear-site-data: revoked vs. only prepared

The report separates what was configured from what was actually written:

| field | meaning |
| --- | --- |
| `configured_types` | the clear-site-data scope for this request |
| `written_types` | the types present in the final response header |
| `revoked_types` | configured **and** written: the browser was really told to clear it |
| `prepared_not_written_types` | configured but absent from the response: nothing was sent, so nothing is revoked |
| `unexpected_types` | written but not configured (e.g. set by another middleware) |

`status` summarizes those fields as `revoked`, `partially_revoked`,
`prepared_not_written`, `unexpected_only` or `not_configured`.

A response that fails while being generated is still recorded. Its headers
have no clear-site-data value, so any configured scope shows up as
`prepared_not_written` rather than as a revocation.

## Cookies: added vs. already present vs. prepared only

Each cookie entry has:

| field | meaning |
| --- | --- |
| `name` | the cookie name, never its value |
| `configured` | the protection attributes SecureHeaders is configured to apply |
| `existing` | protection attributes already on the application's raw cookie |
| `applied` | attributes SecureHeaders actually appended to the delivered response |
| `prepared_not_written` | attributes that would have been appended, when the response was not delivered |
| `preexisting` | configured attributes the raw cookie already carried, so the gem left them alone |
| `conflicts` | attributes already present with a weaker value than configured (e.g. `SameSite=None` while the policy asks for `Lax`) |
| `status` | `added`, `mixed`, `already_present`, `prepared_not_written` or `not_configured` |

`mixed` means some configured protection attributes were appended while
others were already present. This is the usual case for cookies from other
parts of an application that already set `Secure` or `HttpOnly`.

`conflicts` matters for support: it is the one case where an existing rule
keeps a cookie weaker than the policy asks for. `Secure` and `HttpOnly` are
booleans, so any existing value counts as protected. `SameSite` is ranked
`None < Lax < Strict`, and a conflict is reported whenever the existing mode is
weaker than the configured one.

The cookie section also carries a `delivered` boolean. When the response failed
while being generated, `delivered` is `false`, `applied` is empty and every
configured attribute is reported under `prepared_not_written` instead. That
mirrors clear-site-data: a failed response does not protect or revoke anything
in the browser, even though SecureHeaders had prepared the values.

## Comparing a normal logout with a failed response

To answer "what changed because the response failed?", compare the two final
header sets. `compare_headers` ignores cookie values and reports only names and
protection attributes:

```ruby
normal_headers = { "Set-Cookie" => ["sid=abc; Secure"], "Clear-Site-Data" => %("cache", "cookies") }
failed_headers = { "Set-Cookie" => ["sid=abc"] }

SecureHeaders::Diagnostics.compare_headers(normal_headers, failed_headers)
# => {
#      "clear_site_data" => {
#        "normal" => ["cache", "cookies"],
#        "failed" => [],
#        "only_in_normal" => ["cache", "cookies"],
#        "only_in_failed" => []
#      },
#      "cookies" => [
#        {
#          "name" => "sid",
#          "normal" => ["secure"],
#          "failed" => [],
#          "only_in_normal" => ["secure"],
#          "only_in_failed" => []
#        }
#      ]
#    }
```

Pass `nil` or `{}` as the failed headers when response generation failed
before any headers were produced.

## Reading a report

```ruby
status, headers, body = app.call(env)

report = SecureHeaders::Diagnostics.for(Rack::Request.new(env))
report["clear_site_data"]["revoked_types"]
report["cookies"]["cookies"].map { |cookie| [cookie["name"], cookie["status"]] }
```

`Diagnostics.clear_site_data(request, response_headers:)` and
`Diagnostics.cookies(raw_cookies, cookie_config)` build the same sections
without the middleware. They are useful when reproducing a request in a test.
