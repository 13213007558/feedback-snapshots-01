# Net::IMAP security-default upgrade regression

Run from the repository root:

```sh
ruby -Ilib regression/imap_security_default_regression.rb
```

No network and no TCP port binding are required.  Each client is a **real**
`Net::IMAP` connection (real greeting, real receiver thread) whose socket is
one end of an in-process `Socket.pair`; the other end is driven by `FakePeer`.

## What it proves

A connection option can come from three places, and equal pre-restart values do
not imply the same source:

| path | construction | provider |
| --- | --- | --- |
| A fixed | `Config.new(Config[0.4])` | frozen version default `Config[0.4]` |
| B inherited | `Config.new(Config.global)` | live parent `Config.global` |
| C explicit | `Config.new(global, attr: value)` | the instance config itself |

The script (1) starts all three and records each option's source and the value
the live connection actually receives, (2) changes the parent defaults and
resets one attribute on C back to inheritance, then (3) opens new connections.

It separates **history** (what the still-open old connections observe) from the
**post-upgrade** values new connections are built with, and demonstrates the two
timing classes:

- per-response options such as `max_response_size` are re-read by
  `ResponseReader` for every response, so an inherited change reaches an open
  connection on its next response without a reconnect;
- connect-time options such as `open_timeout` are only consumed in `tcp_socket`,
  so a changed value is picked up solely by a brand-new connection.

Exit status is non-zero if any assertion fails.
