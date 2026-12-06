# Local development setup

Ruby 3.3

Run from the repository root:

```sh
sh .feedback/ruby-env.sh install
sh .feedback/ruby-env.sh ruby -Ilib -e 'require '"'"'async/container'"'"'; raise '"'"'fixture assertion failed'"'"' unless (defined?(Async::Container)); puts '"'"'Local baseline passed'"'"''
```

## Per-worker configuration baseline

Two worker jobs can be started together in one container, each approved for its
own working directory and run level. The baseline must hold for every supported
startup mode, and it cannot rely on changing process-global state (`Dir.pwd` or
`ENV`) to manufacture a qualifying value for one worker, because such a change
is shared by every other task in the same process.

Which startup modes guarantee the baseline:

- `Async::Container::Threaded` (thread workers in one process): the run level
  travels on fiber storage (`Fiber[]`), which is isolated per thread/fiber and
  inherited at spawn; the working directory switch uses block-form `Dir.chdir`
  serialized by a mutex, because CRuby raises `conflicting chdir during another
  chdir block` when two threads chdir concurrently.
- `Async::Container::Forked` (forked workers in separate processes): each fork
  gets its own process, so its working directory and environment are isolated by
  the operating system; the run level still uses fiber storage for a portable
  pattern. `Hybrid` inherits the forked entry point and the inner threaded one.

A readiness notification is not sufficient evidence that a worker can accept
work. The regression also reads back the value the worker actually observed
inside the job, and asserts that the sibling task and the controller still see
the unmodified process baseline.

Run the local regression (runtime dependencies only, no test gems required):

```sh
sh .feedback/ruby-env.sh ruby .feedback/local-regression.rb
```

How a failure is reported:

- Each check prints a `PASS`/`FAIL` line grouped by startup mode, covering the
  controller's readiness notifications, the worker's observed values, and the
  sibling/controller baseline.
- The process exits `0` only when every mode passes; any failed check is listed
  under `Local regression FAILED` and the exit status is non-zero, so it can
  gate a release script or CI step directly.

The same assertions live in the Sus suite at
`test/async/container/worker_isolation.rb` for runs with the full test group.
