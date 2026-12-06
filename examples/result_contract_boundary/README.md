# Result failure contracts at the composition boundary

The fixed-type mixin `Dry::Monads::Result(error)` validates failures created
through a service's own `Failure` constructor. Compositions built with
`bind`, `or` and `alt_map` (and generic constructors such as
`Dry::Monads.Failure(...)`) produce or propagate `Result::Failure` objects
directly, so the constructor check never sees the **terminal** result handed
to the caller.

This drill adds the optional boundary contract that closes that gap:

- `Dry::Monads::Result::Contract.enforce!(result, constraint)` checks the
  final `Result` of a composition against the constraint registered at the
  call site.
  - A `Success` is returned untouched — an intermediate, foreign `Failure` may
    have propagated through `bind` and been recovered with `or`.
  - A terminal `Failure` whose value matches the constraint is returned as
    the **same object** (identity and `trace` preserved).
  - A terminal `Failure` outside the constraint raises
    `Dry::Monads::InvalidFailureTypeError` with `#failure` and `#location`;
    the exception backtrace is anchored at the offending Failure's
    construction site (the `alt_map` call in the drill).
- `Dry::Monads::Result::Contract::Boundary` is a mixin for the common base of
  contract-checked services. It prepends a `call` wrapper to the base and to
  every subclass; the wrapper reads the constraint registered by the concrete
  class with `include Dry::Monads::Result(error)` and enforces it on the
  returned result. Classes without a registered constraint keep the legacy,
  unchecked behaviour, so the contract stays opt-in.

## Scenario

`contract_rehearsal.rb` defines two services inheriting one common base and
registering distinct error types:

- `ResultContractRehearsal::UserService` registers `UserError`; its
  `find_user` returns a typed `Failure(UserNotFound)`.
- `ResultContractRehearsal::OrderService` registers `OrderError` and composes
  the user service.

Two paths are compared against what the caller actually receives, the
exception path, and the original `Failure` objects:

1. `call(:recover)` — an outer `Success#bind` receives `UserService`'s legal
   `Failure(UserNotFound)` (legal under `UserError`, outside `OrderError`);
   `Failure#bind` propagates the original object unchanged and `or` recovers
   it into a normal `Success(FallbackOrder)`. The drill asserts the returned
   `Success`, object identity through `bind`, and that the original Failure
   value/trace are intact.
2. `call(:violate)` — `alt_map` rewrites the upstream failure into an
   `OutOfContractSignal` that is not an `OrderError`. The boundary raises
   `InvalidFailureTypeError`; the drill asserts the standard message, the
   rejected value, and that `error.location` / `backtrace.first` point at the
   exact marked `alt_map` line, matching the mapped Failure's `trace`.

Extra checks cover generic constructors with `or_fmap`, a boundary service
without a registered contract, and the unchanged constructor-level contract.

## Run

Reproducible Ruby 3.3 with the bundled `dry-monads` from `.feedback`:

```sh
sh .feedback/ruby-env.sh ruby examples/result_contract_boundary/contract_rehearsal.rb
```

Or with any Ruby that has `dry-monads` available:

```sh
ruby -Ilib examples/result_contract_boundary/contract_rehearsal.rb
```

The script prints one `[ok]`/`[FAIL]` line per assertion and exits non-zero if
any check fails (30 checks).

The same behaviour is locked by the RSpec suite in
`spec/integration/result_contract_boundary_spec.rb`.
