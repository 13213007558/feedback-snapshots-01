# HTTP Cache

This guide explains the shared HTTP cache provided by `protocol-http`.

## Overview

`Protocol::HTTP::Cache` is a small, explicit shared cache intended for reverse and forward proxies. It is not a browser cache or a complete RFC 9111 implementation. The design has three independent, inspectable parts:

- {ruby Protocol::HTTP::Cache::Policy} describes what a response permits: shared, private, no-store, and whether it must always be revalidated.
- {ruby Protocol::HTTP::Cache::Store} holds several representations per URI, selected by the response `Vary` header, and records every lookup, store and revalidation decision.
- {ruby Protocol::HTTP::Cache::Middleware} performs ordinary requests, conditional revalidation and 304 updates.

For the exact cache reuse criteria, refer to {ruby Protocol::HTTP::Cache::Policy} and {ruby Protocol::HTTP::Cache::Store}. The important properties are:

- A `200` response is stored when its merged policy is `:shared` and the response does not use `Vary: *`. `private` and `no-store` responses are not stored by this shared cache.
- A stored entry is served directly only when it is shareable and fresh. A response without an explicit `s-maxage`/`max-age` lifetime, with `max-age=0`, or with `no-cache` is stored for revalidation but is never considered fresh.
- A request participates only when it is a `GET` and carries no `Authorization`. A `no-store` request bypasses the cache entirely. A `no-cache` request may select an entry but always revalidates it before use.
- A 304 updates only the `cache-control` directives it names. Other stored directives and headers are retained. If the merged policy is no longer shareable, only the selected representation is removed from the store.

## Usage

~~~ ruby
require "protocol/http/cache"

store = Protocol::HTTP::Cache::Store.new
cache = Protocol::HTTP::Cache::Middleware.new(origin, store: store)

response = cache.call(request)
~~~

`#call` follows the usual middleware interface. To observe the decision as well, use `#call_with_metadata`:

~~~ ruby
result = cache.call_with_metadata(request)

result.cache_hit?         # => true or false
result.response_type      # => :shared, :private, :no_store or :uncacheable
result.entry_selection    # => {vary: ["accept"], values: {"accept" => "application/json"}}
result.lookup.to_h        # => lookup status, reason and available representations
result.store.to_h         # => store/revalidation acceptance and reason
result.revalidation       # => nil or {not_modified:, reason:, store:}
~~~

## Multiple Representations

Responses which use the same URI but select different representations should include `Vary`:

~~~ ruby
Protocol::HTTP::Response[200, [
	["vary", "accept"],
	["cache-control", "public"],
	["cache-control", "max-age=60"],
], ["..."]]
~~~

`Store#lookup` selects an entry only when the recorded request header values match. A request for a different representation receives `:variant_miss` with `:vary_mismatch`, and the existing representations remain untouched. If matching entries exist but none is currently shareable, the lookup reports `:not_shared` with the policy reason.

A private representation for the same URI does not prevent a shareable one from being stored or used. A full response for one representation retires only that representation; other `Vary` selections remain.
