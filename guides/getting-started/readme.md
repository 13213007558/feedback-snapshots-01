# Getting Started

This guide explains how to get started with `async-http-cache`, a cache middleware for `Async::HTTP` clients and servers.

## Installation

Add the gem to your project:

```bash
$ bundle add async-http-cache
```

## Core Concepts

`async-http-cache` has several core concepts:

- A {Async::HTTP::Cache::General} which represents the main cache middleware that implements a general shared cache according to RFC 9111.
- A cache store system that handles the actual storage and retrieval of cached responses.
- Cache-aware request and response handling that respects HTTP caching headers.

## Usage

The cache middleware can be used with both `Async::HTTP` clients and servers to provide transparent HTTP caching.

### Client Side Caching

Here's how to use the cache with an HTTP client:

```ruby
require "async"
require "async/http"
require "async/http/cache"

endpoint = Async::HTTP::Endpoint.parse("https://www.oriontransfer.co.nz")
client = Async::HTTP::Client.new(endpoint)
cache = Async::HTTP::Cache::General.new(client)

Async do
	2.times do
		response = cache.get("/products/index")
		puts response.inspect
		# <Async::HTTP::Protocol::HTTP2::Response ...>
		# <Async::HTTP::Cache::Response ...>
		response.finish
	end
ensure
	cache.close
end
```

In this example:

1. We create an HTTP client as usual
2. We wrap it with `Async::HTTP::Cache::General` to add caching capability
3. The first request will hit the remote server
4. The second identical request will be served from the cache (if the response is cacheable)

### Caching Behavior

The cache middleware automatically handles:

- **Cacheable Methods**: Only `GET` and `HEAD` requests are cached
- **Cache Headers**: Respects `Cache-Control`, `Expires`, and other standard HTTP caching headers
- **Response Codes**: Only certain response codes (200, 203, 300, 301, 302, 404, 410) are cached
- **Request Validation**: Requests with authorization headers, cookies, or request bodies are not cached

### Important Notes on Vary Header

The `vary` header creates a headache for proxy implementations, because it creates a combinatorial explosion of cache keys, even if the content is the same. Try to avoid it unless absolutely necessary.

### Retention Conventions per Usage

HTTP freshness (`Cache-Control: max-age` and friends) describes when the origin considers a representation valid. Some deployments additionally impose a business retention window per *usage*: for example, two audit workflows share one URL, but the internal review may keep a variant much longer than the external review.

Configure a retention convention with the `retention:` option. A hash maps the purpose name carried by the `x-cache-purpose` request header to a window in seconds. The purpose becomes part of the variant key, so the two usages are stored and hit as separate actual variants:

```ruby
cache = Async::HTTP::Cache::General.new(
	app,
	retention: {
		"audit"    => 60,    # external review: short window
		"internal" => 3600  # internal review: long window
	}
)

cache.call(
	Protocol::HTTP::Request.new(
		"https", "audit.example", "GET", "/report", "HTTP/1.1",
		Protocol::HTTP::Headers.new([["x-cache-purpose", "audit"]])
	)
)
```

A single window may also be supplied as a number or an {Async::HTTP::Cache::Retention} instance, in which case it applies to every variant. When no `retention:` option is given, the cache behaves exactly as before and relies solely on upstream freshness rules.

The effective hit eligibility is the intersection of the two timelines: a variant is served only while the upstream rules consider it fresh **and** its purpose retention window has not ended. The retention window is anchored when the variant is first stored and is not extended by revalidation: a normal `304` may renew HTTP freshness (re-reading the upstream `Cache-Control` rules), but it cannot keep a short-purpose variant alive past its own retention window. Expired variants are not deleted on lookup; they remain in the store so their validators and bodies are available for revalidation and inspection. Explicit pruning (`Store::Memory#prune`) reclaims variants whose retention window has ended while protecting variants still within an active window.

### Controllable Clocks

Freshness and retention calculations use a pluggable time source. Pass `clock:` to {Async::HTTP::Cache::General} (or to {Async::HTTP::Cache::Response}) with an object responding to `#now` or a callable:

```ruby
now = 0
clock = Object.new
def clock.now; now; end

cache = Async::HTTP::Cache::General.new(app, clock: clock, retention: {"audit" => 10})

# ... create variants and revalidate ...
now = 11 # advance the controlled timeline
```

The offline acceptance probe `test/offline/retention_variants.rb` exercises the full two-variant, revalidation, and retention-expiry sequence with an in-memory store and a controlled clock, and runs without a network port:

```sh
sh .feedback/ruby-env.sh ruby test/offline/retention_variants.rb
```

## Custom Cache Stores

By default, the cache uses an in-memory store, but you can provide custom storage backends:

```ruby
# Use a custom store
cache = Async::HTTP::Cache::General.new(client, store: MyCustomStore.new)
```

The store must implement the interface defined by {Async::HTTP::Cache::Store}.
