# Per-hop timeline

Generated offline by `build.rb`; no sockets and no browser.
Only approved target and path codes appear in these records.

| Path | Hop | Executed | From | To | Status | App `Referrer-Policy` | Middleware `Referrer-Policy` | Attribution |
| --- | ---: | :---: | --- | --- | ---: | --- | --- | --- |
| `PATH-A` | 1 | yes | `EDGE-1` | `RELAY-1` | 302 | origin-when-cross-origin | strict-origin-when-cross-origin | default_policy |
| `PATH-A` | 2 | yes | `RELAY-1` | `RELAY-1` | 302 | no-referrer-when-downgrade | no-referrer | named_override |
| `PATH-A` | 3 | yes | `RELAY-1` | `LANDING-1` | 302 | no-referrer-when-downgrade | strict-origin-when-cross-origin | default_policy |
| `PATH-A` | 4 | yes | `LANDING-1` | — | 200 | unsafe-url | same-origin | named_override |
| `PATH-B` | 1 | yes | `EDGE-1` | `RELAY-1` | 302 | origin-when-cross-origin | strict-origin-when-cross-origin | default_policy |
| `PATH-B` | 2 | yes | `RELAY-1` | `RELAY-1` | 302 | no-referrer-when-downgrade | strict-origin-when-cross-origin | default_policy |
| `PATH-B` | 3 | yes | `RELAY-1` | `LANDING-1` | 302 | no-referrer-when-downgrade | no-referrer | named_override |
| `PATH-B` | 4 | yes | `LANDING-1` | — | 200 | unsafe-url | same-origin | named_override |
| `CONTROL` | 1 | yes | `EDGE-1` | `LANDING-1` | 302 | origin-when-cross-origin | strict-origin-when-cross-origin | default_policy |
| `CONTROL` | 2 | no | — | — | — | — | — | unattributable |
| `CONTROL` | 3 | no | — | — | — | — | — | unattributable |
| `CONTROL` | 4 | yes | `LANDING-1` | — | 200 | unsafe-url | same-origin | named_override |
