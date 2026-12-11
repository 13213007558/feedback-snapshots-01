# faktory\_worker\_ruby

![CI status](https://github.com/contribsys/faktory_worker_ruby/actions/workflows/ci.yml/badge.svg)

Faktory\_worker\_ruby is the official Ruby client and worker process for the
Faktory background job server.  It is similar to [Sidekiq](http://sidekiq.org).

```
                       +--------------------+
                       |                    |
                       |     Faktory        |
                       |     Server         |
        +---------->>>>|                    +>>>>--------+
        |              |                    |            |
        |              |                    |            |
        |              +--------------------+            |
+-----------------+                            +-------------------+
|                 |                            |                   |
|    Client       |                            |     Worker        |
|    pushes       |                            |     fetches       |
|     jobs        |                            |      jobs         |
|                 |                            |                   |
|                 |                            |                   |
+-----------------+                            +-------------------+
```

* Client - an API any process can use to push jobs to the Faktory server.
* Worker - a process that pulls jobs from Faktory and executes them.
* Server - the Faktory daemon which stores background jobs in
  queues to be processed by Workers.

This gem contains only the client and worker parts.  The
server part is [here](https://github.com/contribsys/faktory/)

## Requirements

* Ruby 3.2 or higher
* Faktory 1.9 or higher [Installation](https://github.com/contribsys/faktory/wiki/Installation)

Optionally, Rails 7.0+ for ActiveJob.

## Installation

    gem install faktory_worker_ruby

## Documentation

See the [wiki](//github.com/contribsys/faktory_worker_ruby/wiki) for more details.

## Your First Job

Your Jobs should include the Faktory::Job module and have a `perform`
method.

```ruby
class SomeJob
  include Faktory::Job

  def perform(...)
  end
end
```

then just call `SomeJob.perform_async(...)` to create a job.

Arguments to the perform method must be simple types supported
by JSON, exactly like Sidekiq.

## Start the worker

Once you've created a job, you need to start a Worker process to execute
those jobs.

```ruby
bundle exec faktory-worker
```

## Catalog archive coordination across brokers

When an archival catalog fans out one page job per read directory entry and
traffic is cut over between two independent Faktory brokers, the business
catalog number can be reused by a different source on the new broker.
Aggregating page results by that number mixes two catalogs; a late page from
the old catalog then has no place in the new summary.

`Faktory::Archive` provides a client-side coordination kernel that works with
stock OSS Faktory (the Enterprise-only `BATCH`/`TRACK` subsystems are not
required):

* Every catalog instance is accepted with a globally unique `catalog_id`
  alongside its business number, source and broker side. The id — never the
  bare number — is stamped into each page job's `custom` metadata.
* Pages are recorded as accepted members of the catalog ledger before their
  `PUSH` completes, so every already-dispatched late page has a reserved slot.
* Page results are idempotent per `page_key`; redelivery or duplicate receipts
  produce exactly one result and one artifact.
* Closing and finalizing a catalog emits a checksummed completion receipt that
  reconciles the exact member pages, terminal results and artifact files.
* The ledger store is pluggable: `Faktory::Archive::MemoryStore` for tests and
  `Faktory::Archive::FileStore` (atomic JSON + `flock`, safe across containers
  sharing a volume) for production; supply your own Redis/DB adapter for other
  deployments.

```ruby
ledger = Faktory::Archive.file_ledger("/data/archive/ledger.json")
client = Faktory::Client.new(url: ENV["FAKTORY_URL"])
catalog = Faktory::Archive::Catalog.open(
  number: "0007", source: "records-a", side: "old",
  ledger: ledger, client: client
)

catalog.push_page(1, entry_id: "entry-0001")   # stamps catalog/page identity
# ...page workers call ledger.record_result!(catalog_id, page_key, ...)
catalog.close!
receipt = catalog.finalize!                    # raises until every page is terminal
report = catalog.reconcile(artifacts_dir: "/data/archive/artifacts")
```

A complete three-container, two-broker cutover/rollback reference scenario
with collision, late-page, idempotency, receipt and P95 checks lives in
[`examples/catalog_archive/`](examples/catalog_archive/README.md).

## Why not Sidekiq?

Sidekiq is awesome; it's stable and useful. It suffers from two design limitations:

1. Sidekiq uses Redis and Redis is a plain datastore, all Sidekiq features are
   implemented in Ruby and have to travel over the network to access data.
2. Because of (1), Sidekiq is limited to Ruby.  You can't execute jobs
   with, e.g., Python and get the same Sidekiq features.

Instead Faktory is a "smart" server that implements all major features
within the server itself; the worker process can be dumb and rely on
the server for job retries, reservation, Web UI, etc.  This also means
we can create workers in any programming language.

If your organization is 100% Ruby, Sidekiq will serve you well.  If your
organization is polyglot, Faktory will be a better fit.

faktory\_worker\_ruby tries to be Sidekiq API compatible where possible (and
PRs to improve this are very welcome).

## Author

Mike Perham, [@getajobmike](https://ruby.social/@getajobmike), mike @ contribsys.com
