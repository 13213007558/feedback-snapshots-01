# Access-aware conditional GET (Hanami action)

A self-contained, in-memory demonstration of a Hanami read route that serves a
public **summary** and an approved-users **detail** representation of the same
document version.

The point of the demo is the interaction between **authorization** and
**conditional GET**:

- The permission decision happens before any validator is emitted.
- The representation chosen by that decision is part of the ETag variant, so a
  validator for one representation can never validate the other.
- When permission is tightened, a conditional request carrying the old detail
  ETag gets the public summary (`200`), not a `304`.
- When permission is unchanged, the request gets a genuine `304`.
- The public summary remains publicly cacheable, including its `304`.
- An approved caller who explicitly asks for detail after access is revoked gets
  a non-cacheable `403` and must re-request access.

Nothing here uses a server or network. Requests are driven by
`Rack::MockRequest` against a plain Rack route (`ReadRoute#call`), and the action
is a normal `Hanami::Action`.

## What the run shows

| Phase | Permission | Request | Result |
| --- | --- | --- | --- |
| 1 | approved | `GET /documents/7` then conditional | `200` detail, then `304` with `ETag: v1.detail` |
| 2 | revoked | conditional with the old detail ETag | `200` summary, `ETag: v1.summary`, `X-Hanami-Cache: revalidate:variant_changed` |
| 2b | revoked | explicit detail request with the old ETag | `403`, `Cache-Control: private, no-store`, `X-Hanami-Cache: access:re_request` |
| 3 | anonymous | `GET` then conditional | `200` summary, then public `304` (`Cache-Control: public, max-age=60`) |
| 4 | restored | conditional with the original detail ETag | `304` again |
| cross | anonymous | presents a detail ETag | `200` summary, never a `304` |

The business work log records which representation the action actually produced,
independently of the status code. The public cache hit is checked to have run the
summary branch; the detail `304` ran the detail branch.

## Run

From the repository root:

```sh
sh .feedback/ruby-env.sh ruby demo/authorized_conditional_get/scenario.rb
```

The script prints each response's status and headers, then runs 35 self-checks.
It exits non-zero if any check fails. Only the runtime gems in `.feedback`
(`hanami-action` and `rack`) are needed; no server or network is used.

## Library API used

```ruby
response.fresh(
  etag: document.version,                    # same version for both representations
  variant: approved ? :detail : :summary,    # appended to the ETag
  vary: ["Authorization", "Cookie"]          # merged into Vary, not replacing it
)
```

See `lib/hanami/action/cache/conditional_get.rb` and the "Conditional GET with
access-dependent representations" section of `README.md`.
