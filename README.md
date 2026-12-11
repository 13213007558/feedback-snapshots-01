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

## Result deadlines

Archived artifacts can carry an absolute result deadline. The deadline is
stored once (in a small ledger outside the brokers) and copied to both brokers
during a cutover; it is never reset by a retry, a dual-write or a newer worker
version.

```ruby
require "faktory/deadline"

ledger = Faktory::Deadline.file_ledger("/data/faktory/deadlines.json")
plan = Faktory::Deadline::Plan.new(key: "catalog-0007:page-1",
                                  deadline_at: Time.now + 30, ledger: ledger)

# identical deadline and artifact key on both independent brokers
old_client.push(plan.stamp(payload, broker_tag: "old"))
new_client.push(plan.stamp(payload, broker_tag: "new"))
```

```ruby
class ArchivePageJob
  include Faktory::Job
  include Faktory::Deadline::Job

  def perform(catalog_id, page)
    with_result_deadline("#{catalog_id}:#{page}") do |ctx|
      artifact = produce(page)
      ctx.commit("succeeded", payload: artifact)
      artifact
    end
  end
end
```

The worker middleware skips a job whose absolute deadline already passed, so
an expired short artifact cannot be re-timed by a broker switch. A job whose
claim was granted before the deadline stays valid and may commit after it,
which keeps a legitimate slow job from being withdrawn early. Results are
exactly-once per artifact identity: a duplicate copy on the other broker, a
retry or an old-side withdrawal never produces or removes a second copy.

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
