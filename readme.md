# Rackup

`rackup` provides a command line interface for running a Rack-compatible application. It also provides a generic interface for starting a `rack`-compatible server: `Rackup::Handler`. It is not designed for production use.

[![Development Status](https://github.com/rack/rackup/workflows/Test/badge.svg)](https://github.com/rack/rackup/actions?workflow=Test)

## Installation

``` bash
-- For Puma
$ gem install rackup puma

-- For Falcon
$ gem install rackup falcon
```

## Usage

In a directory with your `config.ru` simply run the command:

``` bash
$ rackup
```

Your application should now be available locally, typically `http://localhost:9292`.

### Server Handler

You can also use `Rackup::Handler` to start a server programmatically:

``` ruby
require 'rackup'

# Use the default server:
handler = Rackup::Handler.default
handler.run(app, **options)

# Use a specific server:
handler = Rackup::Handler.get('puma')
handler.run(app, **options)
```

Do not require specific handlers or assume they will exist/work. Instead, use the `default` method to get the best available handler.

## (Soft) Deprecation

For a long time, `rackup` (the executable and implementation) was part of `rack`, and `webrick` was the default server, included with Ruby. It made it easy to run a Rack application without having to worry about the details of the server - great for documentation and demos.

When `webrick` was removed from the Ruby standard library, `rack` started depending on `webrick` as a default server. Every web application and server would pull in `webrick` as a dependency, even if it was not used. To avoid this, the `rackup` component of `rack` was moved to this gem, which depended on `webrick`.

However, many libraries (e.g. `rails`) still depend on `rackup` and end up pulling in `webrick` as a dependency. To avoid this, the decision was made to cut `webrick` as a dependency of `rackup`. This means that `rackup` no longer depends on `webrick`, and you need to install it separately if you want to use it.

As a consequence of this, the value of the `rackup` gem is further diminished. In other words, why would you do this:

``` bash
$ gem install rackup puma
$ rackup ...
```

when you can do this:

``` bash
$ gem install puma
$ puma ...
```

In summary, the maintainers of `rack` recommend the following:

  - Libraries should not depend on `rackup` if possible. `rackup` as an executable made sense when webrick shipped with Ruby, so there was always a fallback. But that hasn't been true since Ruby 3.0.
  - Frameworks and applications should focus on providing `config.ru` files, so that users can use the webserver program of their choice directly (e.g. puma, falcon).
  - There is still some value in the generic `rackup` and `Rackup::Handler` interfaces, but we encourage users to invoke the server command directly if possible.
  - Webrick should be avoided if possible.

## Launch Approval Policy

When `rackup` is launched by a release system, an operations approval table can pin the exact `config.ru` version and the handlers allowed to load. The optional `Rackup::Approval` policy enforces that table on the real startup path:

- The **final bytes** of the configured rackup file are fingerprinted (SHA-256) and matched against the approved config records **before** `Rack::Builder` evaluates the file. If an ordinary deployment replaced the approved path with different content, the launch stops with `Rackup::Approval::Denied` before any config code runs.
- Handler selection is checked for **both** explicit selection (`-s/--server` or `:server`) and default selection (`RACKUP_HANDLER`/`RACK_HANDLER` or the built-in pick). The requested selector is checked against the approved registered handler keys before a handler implementation is loaded, and the resolved handler class is then bound to its actual registry identity (`Rackup::Handler.keys_for`). A handler's display name (`#name`, help text) or an environment default string is never treated as loading permission.
- When no policy is supplied (no `--approval`, no `:approval`, no `RACKUP_APPROVAL`), startup is unchanged.

Pass a JSON approval manifest with the CLI:

```bash
$ rackup --approval /etc/rackup/approval-table.json config.ru
```

or set `RACKUP_APPROVAL=/etc/rackup/approval-table.json`, or pass a policy programmatically:

```ruby
policy = Rackup::Approval.from_manifest(
  "configs"  => [{ "path" => "/srv/app/config.ru", "sha256" => "<sha256 of the approved file>", "version" => "v1" }],
  "handlers" => ["puma"] # canonical registered keys or fully-qualified handler class names
)
Rackup::Server.start(approval: policy, config: "/srv/app/config.ru", server: "puma")
```

Manifest entries may omit `path` to approve a content version independent of its location. The policy accepts an optional observer (`observer: ->(event, details) { ... }`) receiving gate events (`config_read`, `config_allowed`, `config_denied`, `handler_select`, `handler_selector_allowed`, `handler_bound`, `handler_denied`) for audit callbacks.

A runnable, socket-free rehearsal with two marker-only temporary configs and two local handler doubles exercises the valid approval, the replaced-config re-review, and the unapproved default-candidate cases with callback-order assertions:

```sh
sh .feedback/ruby-env.sh ruby examples/approval_launch/approval_rehearsal.rb
ruby examples/approval_launch/spec_approval_rehearsal.rb
```

See `examples/approval_launch/README.md` for the scenario mapping and the recorded callback trace.

## Contributing

We welcome contributions to this project.

1.  Fork it.
2.  Create your feature branch (`git checkout -b my-new-feature`).
3.  Commit your changes (`git commit -am 'Add some feature'`).
4.  Push to the branch (`git push origin my-new-feature`).
5.  Create new Pull Request.
