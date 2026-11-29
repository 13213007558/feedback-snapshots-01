# Scoped body parser approval

A deployment can give Hanami a custom body parser, but approve it for only one route subtree.
This demo shows that approval sitting on the router's **real dispatch boundary**, rather than on a
raw request path prefix.

## What it shows

- Two sibling routes receive the same kind of legal request (an
  `application/x-www-form-urlencoded` form body):
  - `POST /admin/reports` — inside the approved `"/admin"` subtree.
  - `POST /public/reports` — outside it.
- The custom parser records every body it is given, and a counting `rack.input` records every read.
- Each endpoint records what it saw **before business logic runs**: which approval was consulted,
  how many times the stream was read, whether it was rewound, and the params it received.
- The same request is then replayed after the approval is replaced by a new generation.

## Expected results

| request | parser ran | body reads | params seen by endpoint |
| --- | --- | --- | --- |
| `POST /admin/reports` (generation 1) | yes | 1 | `{approved: "title=Hello&amount=2"}` |
| `POST /public/reports` | no | 0 | `{title: "Hello", amount: "2"}` (router default) |
| `POST /admin/reports` (generation 2) | yes, new parser | 1 | `{approved: "title=Hello&amount=2"}` |

`/public/reports` is handled by the router's default form parsing, so it is unaffected by the
approval. `/admin2/reports` is *not* treated as part of `"/admin"`.

## Run it

```sh
sh .feedback/ruby-env.sh ruby demo/scoped_body_parser/demo.rb
```

The program is self-checking: it exits non-zero if any printed expectation is not met.
