# Async::WebSocket

An asynchronous websocket client/server implementation for [HTTP/1](https://tools.ietf.org/html/rfc6455) and [HTTP/2](https://tools.ietf.org/html/rfc8441).

[![Development Status](https://github.com/socketry/async-websocket/workflows/Test/badge.svg)](https://github.com/socketry/async-websocket/actions?workflow=Test)

## Usage

Please see the [project documentation](https://socketry.github.io/async-websocket/) for more details.

  - [Getting Started](https://socketry.github.io/async-websocket/guides/getting-started/index) - This guide shows you how to implement a basic client and server.

  - [Rails Integration](https://socketry.github.io/async-websocket/guides/rails-integration/index) - This guide explains how to use `async-websocket` with Rails.

### Deferred handler takeover (`Handoff`)

A gateway can complete the HTTP upgrade (`101`) or HTTP/2 `CONNECT` (`200`) and hand the WebSocket stream to the application before the upper handler is ready — for example while loading project configuration. During that pause the connection may already receive pings, business messages, or a close frame.

`Async::WebSocket::Handoff` is an opt-in `handler:` that makes the handoff boundary explicit and works identically for both delivery transports:

- Control frames (`ping`/`pong`/`close`) are processed by the protocol immediately, including automatic pong replies and the close handshake.
- Complete business messages are buffered in arrival order and delivered exactly once, only after `#accept`.
- `#reject` (or a configuration-load failure) discards the buffered early data and closes with the requested code/reason; no unaccepted handler ever sees it.

``` ruby
Async::WebSocket::Adapters::HTTP.open(request, handler: Async::WebSocket::Handoff) do |handoff|
	handoff.on_close = ->(code, reason) { logger.info("peer closed", code: code, reason: reason) }

	begin
		configuration = Project::Configuration.load(request)
	rescue => error
		handoff.reject(Async::WebSocket::Error::INTERNAL_ERROR, "configuration load failed")
	else
		handoff.accept do |connection|
			while message = connection.read
				connection.write(message)
			end
		end
	end
end
```

The same option is forwarded by `Async::WebSocket::Server` and the Rack adapter. A transport-level acceptance driver that interleaves early ping/message/close for both HTTP/1 upgrade and HTTP/2 CONNECT, plus successful takeover, rejection and cross-connection isolation, runs without the `sus` dependency:

``` shell
sh .feedback/ruby-env.sh ruby -Ilib test/handoff_acceptance.rb
```

## Releases

Please see the [project releases](https://socketry.github.io/async-websocket/releases/index) for all releases.

### v0.30.2

  - Adopt reviewed GitHub release pull requests, RubyGems Trusted Publishing, and release attestations instead of legacy certificate signing.

### v0.30.1

### v0.30.0

  - Improved error handling.
  - Modernized the gem and refreshed dependencies.

### v0.29.1

  - Improved `connection&.close` handling.

### v0.29.0

  - Added nonce processing to HTTP/2 WebSockets for HTTP/1 proxy compatibility.

### v0.28.0

  - Added `ConnectionError` with access to the failed response.

### v0.27.0

  - Updated the Rails integration guide summary.
  - Modernized the gem and refreshed dependencies.

### v0.26.2

  - Compared requested WebSocket protocols case-insensitively.
  - Updated the Binance, chat, MUD, and Rack examples.
  - Improved documentation, including the Rails integration guide.
  - Removed obsolete Polygon.io and Utopia examples.

### v0.26.1

  - Removed the direct dependency on `async-io`.
  - Updated the `sus-fixtures-async-http` dependency.

### v0.26.0

  - Improved validation of WebSocket requests.
  - Ensured HTTP/2 requests include the `:scheme` pseudo-header.
  - Improved HTTP/1 stream checks.
  - Fixed arguments passed to 404 responses.
  - Updated documentation and links.

## Contributing

We welcome contributions to this project.

1.  Fork it.
2.  Create your feature branch (`git checkout -b my-new-feature`).
3.  Commit your changes (`git commit -am 'Add some feature'`).
4.  Push to the branch (`git push origin my-new-feature`).
5.  Create new Pull Request.

### Running Tests

To run the test suite:

``` shell
bundle exec sus
```

### Making Releases

To prepare a release pull request:

``` shell
bundle exec bake gem:github:release:patch # or minor or major
```

See [bake-gem-github](https://github.com/socketry/bake-gem-github) for setup and publishing details.

### Developer Certificate of Origin

In order to protect users of this project, we require all contributors to comply with the [Developer Certificate of Origin](https://developercertificate.org/). This ensures that all contributions are properly licensed and attributed.

### Community Guidelines

This project is best served by a collaborative and respectful environment. Treat each other professionally, respect differing viewpoints, and engage constructively. Harassment, discrimination, or harmful behavior is not tolerated. Communicate clearly, listen actively, and support one another. If any issues arise, please inform the project maintainers.
