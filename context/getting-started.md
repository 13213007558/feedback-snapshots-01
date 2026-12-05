# Getting Started

This guide explains how to use the `async-pool` gem to manage connection pooling.

## Installation

Add this gem to your project:

~~~ bash
$ bundle add async-pool
~~~

## Core Concepts

- {ruby Async::Pool::Controller} provides support for both singleplex (one stream at a time) and multiplex resources (multiple streams at a time).
- {ruby Async::Pool::Resource} is provided as an interface and to document how to use the pools. However, you wouldn't need to use this in practice and just implement the appropriate interface on your own objects.

## Simplex Usage

A simplex pool is one where each resource can only be used one at a time. This is the most common type of pool, where each resource represents a single connection, e.g. `HTTP/1`.

~~~ ruby
pool = Async::Pool::Controller.new(Async::Pool::Resource)

pool.acquire do |resource|
	# resource is implicitly released when exiting the block.
end

resource = pool.acquire

# Return the resource back to the pool:
pool.release(resource)
~~~

## Multiplex Usage

A multiplex pool is one where each resource can be used multiple times concurrently. This is useful for resources that can handle multiple connections at once, e.g. `HTTP/2`.

~~~ ruby
pool = Async::Pool::Controller.wrap do
	# This resource can be used concurrently by up to 4 tasks:
	Async::Pool::Resource.new(2)
end

resources = 4.times.map do
	# Acquire a resource from the pool:
	pool.acquire
end

resources.each do |resource|
	# Return the resource back to the pool:
	pool.release(resource)
end
~~~

## Limit and Concurrency

There are two key parameters to consider when using a pool:

- `limit` is the maximum number of resources that can be acquired at once.
- `concurrency` is the maximum number of resources that can be created concurrently.

If the pool does not have any resources available, and the number of resources is less than the limit, a new resource will be created, otherwise the task will wait until a resource is available.

Creating resources can take time, and if multiple tasks are waiting for resources, it may be beneficial to create resources concurrently. Simplex resources are probably better created concurrently, while multiplex resources may be better created serially, as after a resource is created, it can be used by multiple tasks.

## Capacity Receipts

A production pool can change capacity without the caller noticing: a resource may be reclaimed while idle, a holder may return a resource, or a new resource creation may fail. A log line which only reports "waiting to borrow" cannot tell those events apart.

A pool can optionally record a low-disclosure {ruby Async::Pool::CapacityReceipt} for each capacity event. Receipts are not recorded until you ask for them, so the normal acquisition path is unchanged:

~~~ ruby
pool.capacity_receipts # begins recording and returns the receipts recorded so far
~~~

Each receipt exposes the public `kind` (`created`, `creation_failed`, `idle_reused`, `waited`, `returned`, `pruned`, `drained`, `reclaimed`, `retired`), the `outcome` (`available`, `closed`, `waiting`, `failed`, or `held`), a monotonic `sequence`, and an opaque `resource_id`. It never exposes the resource object itself, so it is safe to log.

The outcome answers whether the event actually changed the pool's real available capacity:

- `available` — the event added or exposed a usable resource (a successful creation, or a return/reuse which can now be borrowed).
- `closed` — the event removed a resource from the pool, and the resource was really closed.
- `waiting` — the event could not hand out capacity, so the caller must keep waiting.
- `failed` — a creation attempt did not add a resource.
- `held` — a holder returned a reusable resource whose concurrency is still saturated by other holders; nothing became available yet.

For example, to distinguish the three events during an incident:

~~~ ruby
receipts = pool.capacity_receipts

# ... run the operations under investigation ...

receipts.each do |receipt|
	Console.logger.info(self, "pool capacity", receipt.as_json)
end
~~~

The `sequence` can be reconciled with the underlying trace and with the next successful borrow: if a `creation_failed` receipt appears, the pool's size is unchanged, and a later `idle_reused` or `returned` receipt shows which real resource the next borrow actually used. When a holder returns a non-reusable resource whose retirement must wait for the final holder, the `returned` receipt's outcome is `closed` and the following `reclaimed` receipt carries `metadata[:linked_sequence]` pointing back to it — matching the single real close.

When the traces provider is enabled, the receipt fields are attached to each span produced by `async.pool.create`, `async.pool.acquire`, `async.pool.release`, `async.pool.retire`, `async.pool.prune`, and `async.pool.drain`, using `capacity.kind`, `capacity.outcome`, `capacity.sequence`, and `capacity.resource_id` attributes.

