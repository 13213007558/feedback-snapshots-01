# Listen-address pre-flight audit

Verifies the `Host`/`Port` pair that `Rackup::Server#start` finally hands to a
handler, without starting a process or binding any port.

## Why this is needed

Three layers can influence the listen address, and they do not all behave the
same way:

1. **Defaults** — `Rackup::Server#default_options` supplies `Host: "localhost"`
   (or `"0.0.0.0"` when `RACK_ENV` is not `development`) and `Port: 9292`.
2. **Command-line options** — `rackup -o/--host` and `-p/--port` are parsed by
   `Rackup::Server::Options` into string-valued `:Host`/`:Port`, then merged
   *over* the defaults (`default_options.merge(@options)`).
3. **Programmatic options hash** — `Rackup::Server.new(Host:, Port:)` sets
   `@use_default_options = false`, so **no defaults are merged at all**.

Two findings specific to Rack 3 / rackup 2.x are worth calling out:

- `config.ru` first-line magic comments (`#\ -p 4567`) are **no longer
  supported**; `Rack::Builder.load_file` raises instead of overriding anything.
- Options passed to `Rack::Builder` stay on the builder object and are never
  merged back into the server's `Host`/`Port`. The `.ru` file builds the app,
  not the listen address.

## What is pre-flight vs. start-time

| Settable before start (static)                              | Only provable at start                          |
|-------------------------------------------------------------|-------------------------------------------------|
| Default `Host`/`Port` for each `RACK_ENV`                   | Which handler class actually resolves          |
| How `-o`/`-p` map into `:Host`/`:Port` (strings)            | `Handler.default` pick (puma/falcon/webrick)    |
| The two merge rules (ARGV vs. options hash)                 | `RACKUP_HANDLER`/`RACK_HANDLER` env override    |
| That magic comments are rejected                           | Handler-local re-selection (e.g. WEBrick)       |
| That builder options never reach the server                | OS/sandbox permission to actually bind          |

## Files

- `listen_audit.rb` — runnable report. Part 1 is the read-only baseline;
  Part 2 runs five dry runs through a recording handler.
- `spec_listen_audit.rb` — self-contained minitest spec (no repo test-helper
  dependency), covering defaults, CLI parsing, magic-comment rejection, the
  recording handler, guard restoration, and approval staleness.

## Run

```sh
ruby examples/listen_audit/listen_audit.rb
ruby examples/listen_audit/spec_listen_audit.rb
```

On a Ruby without a globally installed `rack`, point `RUBYLIB` at a rack gem,
for example:

```sh
RUBYLIB=".venv/gems/ruby/3.3.0/gems/rack-3.2.9/lib" \
  /opt/homebrew/opt/ruby@3.3/bin/ruby examples/listen_audit/listen_audit.rb
```

## How "no port is opened" is guaranteed

A `ListenAudit::Guard` replaces the `#initialize` of every socket class
(`TCPServer`, `UDPSocket`, `UNIXServer`, `TCPSocket`, `Socket`, ...) and the
class-level `.open` for the duration of each dry run, raising
`SocketForbidden` on any bind attempt. The original methods are restored in an
`ensure` block (covered by a spec). The recording handler itself only stores
the arguments it receives — it never constructs a socket.

## Reading the demos

- **A** — no override; defaults reach the handler.
- **B** — real ARGV parse; `-o`/`-p` win over defaults (port stays a String).
- **C** — options-hash path; defaults are suppressed, only supplied keys exist.
- **D** — a `.ru` file and builder options cannot change the address.
- **E** — the same registered handler is re-resolved and its address
  re-selected after config load; the pre-existing approval is shown as stale
  once the address changes, and the WEBrick-style `BindAddress`/`Port`
  derivation is shown alongside the raw delivered pair.
