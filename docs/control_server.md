# Control Server

Puma has a built-in control server that can be used to query and control Puma.

```
$ puma --control-url tcp://127.0.0.1:9293 --control-token foo
```

Puma will start the control server on localhost port 9293. All requests to the control server will need to include a control token (in this case, `token=foo`) as a query parameter. This allows for simple authentication. Check out `Puma::App::Status` or [status.rb](https://github.com/puma/puma/blob/main/lib/puma/app/status.rb) to see what the control server has available.

You can also interact with the control server via `pumactl`. This command will restart Puma:

```
$ pumactl --control-url 'tcp://127.0.0.1:9293' --control-token foo restart
```

To see a list of `pumactl` options, use `pumactl --help`.

## Accessing stats

Stats can be accessed in two ways:

### control server

`$ pumactl stats` or `GET /stats`

### Puma.stats

`Puma.stats` produces a JSON string. `Puma.stats_hash` produces a ruby hash.

#### in single mode

Invoke `Puma.stats` anywhere in runtime, e.g. in a rails initializer:

```ruby
# config/initializers/puma_stats.rb

Thread.new do
  loop do
    sleep 30
    puts Puma.stats
  end
end
```

#### in cluster mode

Invoke `Puma.stats` from the master process

```ruby
# config/puma.rb

before_fork do
  Thread.new do
    loop do
      puts Puma.stats
      sleep 30
    end
  end
end
```


## Explanation of stats

`Puma.stats` returns different information and a different structure depending on if Puma is in single vs. cluster mode. There is one top-level attribute that is common to both modes:

* started_at: when Puma was started

### single mode and individual workers in cluster mode

When Puma runs in single mode, these stats are available at the top level. When Puma runs in cluster mode, these stats are available within the `worker_status` array in a hash labeled `last_status`, in an array of hashes where one hash represents each worker.

* backlog: requests that are waiting for an available thread to be available. If this is frequently above 0, you need more capacity.
* running: how many threads are spawned. A spawned thread may be busy processing a request or waiting for a new request. If `min_threads` and `max_threads` are set to the same number,
  this will be a never-changing number (other than rare cases when a thread dies, etc).
* busy_threads: `running` - `how many threads are waiting to receive work` + `how many requests are waiting for a thread to pick them up`.
  This is a "wholistic" stat reflecting the overall current state of work to be done and the capacity to do it.
* pool_capacity: `how many threads are waiting to receive work` + `max_threads` - `running`. In a typical configuration where `min_threads`
  and `max_threads` are configured to the same number, this is simply `how many threads are waiting to receive work`. This number exists only as a stat
  and is not used for any internal decisions, unlike `busy_threads`, which is usually a more useful stat.
* max_threads: the maximum number of threads Puma is configured to spool per worker
* requests_count: the number of requests this worker has served since starting
* reactor_max: the maximum observed number of requests held in Puma's "reactor" which is used for asynchronously buffering request bodies. This stat is reset on every call, so it's the maximum value observed since the last stat call.
* backlog_max: the maximum number of requests that have been fully buffered by the reactor and placed in a ready queue, but have not yet been picked up by a server thread. This stat is reset on every call, so it's the maximum value observed since the last stat call.

### cluster mode

* phase: which phase of restart the process is in, during [phased restart](restart.md)
* workers: ??
* booted_workers: how many workers are currently running?
* old_workers: ??
* worker_status: array of hashes of info for each worker (see below)

### worker status

* started_at: when the worker started
* pid: the process id of the worker process
* index: each worker gets a number. If Puma is configured to have 3 workers, then this will be 0, 1, or 2
* booted: if it's done booting [?]
* last_checkin: Last time the worker checked in with the master process.
* last_status: a hash of info about the worker's state handling requests. See the explanation for this in "single mode and individual workers in cluster mode" section above.


## Runtime admission control (temporary peak policy)

Puma can apply a reversible, operator-confirmed admission capacity to the
running process without restarting it or changing its listener/PID. The
configured `max_threads` remains the hard thread ceiling; the admission
capacity only gates requests that **start after** the confirmation. Work that
already holds an acceptance id is never purged: queued work drains and every
acceptance item reaches exactly one terminal state. See
[admission.md](admission.md) for the full design, the evidence record shape
and the end-to-end check.

The control server exposes three commands (all also available through
`pumactl`):

* `GET /admission` — the combined JSON record: current policy and undo
  history, gate gauges, the thread-pool stats, the reactor socket-wait count
  (`socket_wait.reactor_clients`) and the acceptance list
  (`acceptance.tickets` / `acceptance.request_receipts`). This command is
  read-only and is allowed under `data_only: true`.
* `GET /admission-apply?capacity=N&fast_reserve=R&reason=...` — confirm a
  new effective capacity `N` (`1..max_threads`) with `R` slots reserved for
  the fast/health lane. Returns the new policy and the full record. Invalid
  values return `400`.
* `GET /admission-revert` — withdraw the latest confirmed policy and restore
  the previous one. Reverting all the way to the configured baseline returns
  the controller to native (non-blocking) scheduling.

```
$ pumactl --control-url tcp://127.0.0.1:9293 admission
$ pumactl --control-url tcp://127.0.0.1:9293 admission-apply 8 3
$ pumactl --control-url tcp://127.0.0.1:9293 admission-revert
```

The same operations are available in-process on `Puma::Server`:
`server.confirm_admission(capacity:, fast_reserve:, reason:)`,
`server.revert_admission!` and `server.admission_record`, and through
`Puma::ServerPluginControl#confirm_admission` for plugins. Business code can
record its own acceptance ids with
`server.admission.accept_ticket!(id)` / `finish_ticket!(id, outcome:)`.

## Examples

Here are two example stats hashes produced by `Puma.stats`:

### single

```json
{
  "started_at": "2021-01-14T07:12:35Z",
  "backlog": 0,
  "running": 5,
  "pool_capacity": 5,
  "max_threads": 5,
  "requests_count": 3
}
```

### cluster

```json
{
  "started_at": "2021-01-14T07:09:17Z",
  "workers": 2,
  "phase": 0,
  "booted_workers": 2,
  "old_workers": 0,
  "worker_status": [
    {
      "started_at": "2021-01-14T07:09:24Z",
      "pid": 64136,
      "index": 0,
      "phase": 0,
      "booted": true,
      "last_checkin": "2021-01-14T07:11:09Z",
      "last_status": {
        "backlog": 0,
        "running": 5,
        "pool_capacity": 5,
        "max_threads": 5,
        "requests_count": 2
      }
    },
    {
      "started_at": "2021-01-14T07:09:24Z",
      "pid": 64137,
      "index": 1,
      "phase": 0,
      "booted": true,
      "last_checkin": "2021-01-14T07:11:09Z",
      "last_status": {
        "backlog": 0,
        "running": 5,
        "pool_capacity": 5,
        "max_threads": 5,
        "requests_count": 1
      }
    }
  ]
}
```

## Monitoring

* [puma-status](https://github.com/ylecuyer/puma-status) — Monitor CPU/Mem/Load of running puma instances from the CLI
