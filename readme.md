# Async::Pool

Provides support for connection pooling both singleplex and multiplex resources.

[![Development Status](https://github.com/socketry/async-pool/workflows/Test/badge.svg)](https://github.com/socketry/async-pool/actions?workflow=Test)

## Usage

Please see the [project documentation](https://socketry.github.io/async-pool/) for more details.

  - [Getting Started](https://socketry.github.io/async-pool/guides/getting-started/index) - This guide explains how to use the `async-pool` gem to manage connection pooling.

## Purpose-Based Authorization

A borrow can carry an optional business `purpose` (positional or `purpose:` keyword). The pool still performs its health check while selecting a candidate, but the resource's `allow_purpose?(purpose)` hook is evaluated again at the handoff boundary — after the lease has been claimed and immediately before the resource is yielded or returned:

``` ruby
pool.acquire(purpose: "report") do |resource|
  # The resource passed its health check and was authorized for this purpose.
  resource.handle_report(request)
end

# Positional form is equivalent:
pool.acquire("admin") { |resource| ... }
```

Resources implement `allow_purpose?(purpose)` to restrict which purposes they may serve (the default `Async::Pool::Resource` authorizes every purpose, and resources without the hook keep working unchanged). A rejected purpose raises `Async::Pool::PurposeDenied`; a borrow cancelled while the handoff check is in flight raises `Async::Cancel`. In both cases only that borrow's provisional lease is released, so leases held by other tasks are unaffected. Omitting `purpose` preserves the original acquire behavior exactly.

`Controller#probe(resource)` is a read-only health entry point for background checks: it only calls `viable?`, never changes usage or availability, and never evaluates a purpose or invokes business capability.

The contract is verified by an event-driven acceptance suite with two recording resource doubles:

``` bash
sh acceptance/run.sh
```

## Releases

Please see the [project releases](https://socketry.github.io/async-pool/releases/index) for all releases.

### v0.12.0

  - Use identity-based tracking for pooled resources and preserve insertion order when selecting available resources.

### v0.11.2

## Contributing

We welcome contributions to this project.

1.  Fork the repository.
2.  Create your feature branch (`git checkout -b my-new-feature`).
3.  Commit your changes (`git commit -am 'Add some feature.'`).
4.  Push to the branch (`git push origin my-new-feature`).
5.  Create a new pull request.

### Running Tests

To run the test suite:

``` bash
$ bundle exec sus
```

### Making Releases

To make a new release:

``` bash
$ bundle exec bake gem:release:patch # or minor or major
```

### Developer Certificate of Origin

In order to protect users of this project, we require all contributors to comply with the [Developer Certificate of Origin](https://developercertificate.org/). This ensures that all contributions are properly licensed and attributed.

### Community Guidelines

This project is best served by a collaborative and respectful environment. Treat each other professionally, respect differing viewpoints, and engage constructively. Harassment, discrimination, or harmful behavior is not tolerated. Communicate clearly, listen actively, and support one another. If any issues arise, please inform the project maintainers.
