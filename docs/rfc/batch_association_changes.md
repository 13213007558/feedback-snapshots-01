# RFC: Batch association changes in the admin

Status: design for review. No library API is added by this document. The executable proof is
[`spec/cancan/batch_association_change_spec.rb`](../../spec/cancan/batch_association_change_spec.rb).

## Problem

The admin lets an operator select several records from a list and change their association in one
submission. The list is already scoped to what the operator can see, but a row in that list being
operable on its own does not prove that the same operation can be submitted for the whole batch.

Three separate questions are being conflated:

1. **Which rows may appear in the list?** `accessible_by` answers this with a SQL filter.
2. **May these exact rows be changed now?** This needs a per-record decision on the state that will
   be written, not on the state that was rendered.
3. **May the batch be committed as a unit?** This needs all records to pass (2), plus the target
   association to be authorized, plus a transaction boundary so a partial batch never survives.

CanCanCan is an authorization library. It should own the decisions in (1) and (2) and the vocabulary
in (3); it should not own HTTP rendering, background-job retries, or the application's chosen
isolation level.

## What the existing entry points are for

| Entry point | Answers | Safe for a batch? | Why |
| --- | --- | --- | --- |
| `accessible_by(ability, action)` | Which records match the rules for this action | No, filter only | It returns a relation (`lib/cancan/model_additions.rb:23`). It is a set filter, not an all-of proof. |
| `can?(:action, Class)` | "Is there any record of this class I may act on?" | No | Conditions and blocks are ignored for a class (`lib/cancan/conditions_matcher.rb:21-22`, `docs/check_abilities_mistakes.md:23`). It passes even when no listed record is allowed, and the proof has a case where the scoped list is empty. |
| `can?(:action, any: [records])` | "Is at least one of these allowed?" | No | The name and implementation are any-of, not all-of (`lib/cancan/ability.rb:75`, `lib/cancan/ability.rb:298`). |
| `can?(:action, record)` | Whether this record, in its current in-memory state, is allowed | Necessary, not sufficient | It reads the record as passed. An association changed in the database after loading is invisible until reloaded. |
| `can?(:action, record, attribute)` / `permitted_attributes` | Whether the specific attribute being changed is allowed | Necessary | A batch that writes `project_id` must be authorized for `:project_id`, not only for the record. `permitted_attributes` returns `[:project_id]` for the rule used in the proof. |
| `authorize!` | `can?` plus `CanCan::AccessDenied` | Necessary per record and for the target | It raises; it does not roll anything back. It is the per-record decision primitive. |
| `load_and_authorize_resource` / `authorize_resource` | Member actions and the index scope | Not for a batch | It authorizes the single loaded member or the collection scope (`lib/cancan/controller_resource.rb:44`, `lib/cancan/controller_resource.rb:162`). There is no collection update endpoint. |

The class check is especially dangerous here: `can?(:accept_task, Project)` is `true` whenever at
least one project is acceptable and `authorize!(:accept_task, Project)` passes for the same reason.
A batch target and every member must be decided as instances.

## Design

Use three phases. The same phase code runs on preview (`prepare`) and on submit (`apply`), so the
evidence can be reproduced without trusting client-supplied facts.

### 1. Prepare: decide and freeze evidence

Inside a transaction:

1. Reject an empty batch or a batch with duplicate ids.
2. Lock the target and authorize it as an instance. Locking it before the members prevents a
   target that changes between the decision and the write.
3. Lock the member rows in a deterministic order (`ORDER BY id`), then check that the locked set is
   exactly the requested set. Missing rows and rows that moved out of scope fail the whole batch.
4. For each locked record, run `authorize!` for the action **and** for the attribute being written.
   The attribute check is the one that matters for a rule written as
   `can :move, Task, [:project_id], ...`: `authorize!(:move, task)` passes on the record, and
   `authorize!(:move, task, :project_id)` proves the written column is permitted. The proof runs
   both.
5. Compare the locked records' versions with the versions the operator saw. This is the
   optimistic-concurrency check that detects an association change that leaves the record inside
   the scope, e.g. moved from one of the operator's projects to another.
6. Return a `Plan` containing the exact ids, the target id, and the versions. Do not return
   authorized records as a capability token: the records will be re-read on submit.

`prepare` writes nothing. Its transaction exists to make the lock and decision window consistent,
not to commit a change.

### 2. Apply: re-check, then write in one transaction

`apply` takes the `Plan`, repeats phase 1 against the locked rows, and only then writes. It never
trusts the plan's ids as proof of permission; the plan only narrows the set and supplies the
versions.

All writes happen inside one transaction:

```ruby
Task.transaction do
  records = lock_and_authorize!      # same code as prepare
  records.each { |task| task.update!(project: target) }
end
```

If any record raises, the transaction rolls back every write. The proof makes this concrete: the
first task is written, the second fails model validation, and the store is unchanged.

### 3. Map failures to a small, non-disclosing error surface

The controller/job should expose a small set of outcomes and nothing more specific:

| Internal outcome | Public response | Notes |
| --- | --- | --- |
| `CanCan::AccessDenied` on any member or on the target | `403` `batch_not_permitted` | Same response whether the id is forbidden or absent. |
| `ActiveRecord::RecordNotFound` (target or member) | `403` `batch_not_permitted` | Merging into the denied response is deliberate: ids are user-supplied and the list is already scoped. |
| Version mismatch / `StaleObjectError` | `409` `batch_changed` | Means the operator saw an older row. Re-fetch the rows the operator may see and retry. Do not say which record changed if that record may now be outside the operator's scope. |
| Duplicate ids, empty batch | `422` `invalid_batch` | Input shape, no record detail. |
| Model validation failure | `422` `batch_rejected` | Only safe once every member is inside the operator's scope, as in this design. Otherwise return a generic failure and log the record ids server-side. |

The important rule is not the status codes, it is that the response must not distinguish
"record exists but you cannot touch it" from "record does not exist". Otherwise the batch endpoint
becomes an existence oracle that bypasses the scoped list.

### 4. What the list still needs

The list remains `Task.accessible_by(current_ability, :move)`. That scope is a rendering filter:
it is what makes the rows visible and it is cheap to page. It must not be used as the submit-time
proof because:

- It is one SQL predicate. It says nothing about a per-row decision made seconds later.
- It cannot be produced for a rule defined only with a block: `accessible_by` raises
  `CanCan::Error` (`lib/cancan/ability/rules.rb:101`). The proof includes this case.
- It cannot be produced for a rule defined with raw SQL: `can?` raises `CanCan::Error`
  (`lib/cancan/ability/rules.rb:90`) while `accessible_by` still returns rows. A batch that checks
  individual records will therefore fail closed at submit if such a rule exists; that is the correct
  default, and the application must decide whether to support it by checking a different action or
  by removing the raw SQL rule.
- Attribute rules are not applied when loading records (`docs/accessible_attributes.md:99`), so the
  scope proves row visibility, not write permission.

### 5. Association changes during the operation

There are three distinct races and each needs a different guard:

| Race | Example | Guard | Public outcome |
| --- | --- | --- | --- |
| A member moves out of scope | Row is moved to another owner between list and submit | Locked set plus per-record `authorize!` | `batch_not_permitted` |
| A member changes but stays in scope | Row moves from project A to project B, both owned by the actor | Version check against the locked row | `batch_changed` |
| The target changes | Target loses `active` or changes owner | Target locked and authorized as an instance | `batch_not_permitted` |

Without the version check, the second race silently applies the batch to a row the operator did not
review. `updated_at` alone is not sufficient because it can collide at coarse precision; use
`lock_version` (optimistic locking) or an explicit version/`updated_at` value captured with the
rendered row, and compare it inside the same transaction that writes.

The lock ordering matters. Lock the target first, then members ordered by primary key. Two batches
with overlapping members but different targets still follow the same order for members; a batch
that targets a project that is also a member of another batch must be documented in the application
if that cycle is possible. The same service used elsewhere must follow the same order or deadlocks
become possible; the proof only establishes that the two phases use one order consistently.

### 6. Batch size and deadlocks

The design assumes a bounded batch. The request should cap the number of ids (for example 100 or
500) and reject larger batches with `invalid_batch`. Above that size, use a background job that
processes deterministic chunks, and make the job idempotent: the job re-runs `prepare`/`apply` for
each chunk and reports per-chunk outcomes. A job must not hold one transaction open while waiting
on user input.

Locking many rows is a contention decision for the application. On PostgreSQL, `SELECT ... FOR
UPDATE` on a large set can block unrelated writes; on MySQL, gap locks depend on the index and
isolation level. The design keeps the number of locked rows equal to the batch size, not the table
size.

## Executable proof

The proof uses two objects, `Task one` and `Task two`, both in the actor's project, and a target
project also owned by the actor. The spec file is `spec/cancan/batch_association_change_spec.rb`;
the reference service is `BatchAssociationDesign::MoveTasks` in that file. Its `Plan` is the
prepared evidence: exact ids plus `lock_version` values, with no records attached.

Two points about the runtime: the spec runs on SQLite, where `lock` is a no-op, so the proof
demonstrates the *decision order and transaction rollback*, not real row-level serialization. The
foreign-key checks and the version check are enforced in Ruby, in the same order they would run
against PostgreSQL or MySQL. A production review must still verify the lock plan on the target
database and the deployment's isolation level.

Run it with the local harness:

```sh
sh .feedback/ruby-env.sh rspec -r active_record -Ispec spec/cancan/batch_association_change_spec.rb
```

What the examples establish:

1. **The scope is a filter, not a proof.** The scope returns both ids, but the class check, the
   `any:` check, `permitted_attributes`, and the attribute checks are all separately demonstrated;
   none of them is an all-of decision. A dedicated example shows `any:` passing when only one of
   the two records is allowed, and another shows class-level `authorize!` passing while a foreign
   record is denied. A third shows a class-level `authorize!` passing for an actor whose scoped list
   is empty, which is the extreme form of the same mistake.
2. **Prepare writes nothing.** `prepare` locks both rows, authorizes both, returns a plan with both
   ids and versions `0`, and the store is byte-for-byte unchanged.
3. **Apply commits both.** The plan applies both updates in one transaction. The spec asserts
   `plan.apply!(ability: ability) == 2` and both rows then point at the target.
4. **Association change inside scope is stale.** After `prepare`, task two moves to a sibling
   project owned by the same actor. `apply` raises `Stale`; the spec snapshot shows task two in the
   sibling project with `lock_version` 1 and task one still in the source project.
5. **Association change out of scope is denied.** Task two moves to another owner. `apply` raises
   `Denied`; the same snapshot proves task one was not written.
6. **Target change is denied.** The target becomes inactive after `prepare`; `apply` raises
   `Denied`.
7. **Disappearing member is denied.** A member is destroyed after `prepare`; `apply` raises
   `Denied` and only task one remains.
8. **Write-phase exception rolls back.** The second row's `locked` flag is changed with
   `update_columns` (no `lock_version` bump), so the version check passes. The first row's update
   then gets rolled back when the second fails model validation; the snapshot is unchanged.
9. **Block-only rules fail closed.** `accessible_by` raises `CanCan::Error`, and the batch cannot
   be scoped that way. The application must not silently fall back to "check the class once".
10. **Raw SQL rules are asymmetric.** `accessible_by` returns both rows, while `can?` raises
    `CanCan::Error`. Using either as the only submit-time check is wrong; a batch must treat this
    as a configuration the ability owner has to resolve.
11. **Input shape is rejected early.** Empty and duplicate id batches raise `invalid_batch` before
    any lock or write.

## Rejected alternatives

- **Authorize the class once, then update all.** This is the exact failure in
  `docs/check_abilities_mistakes.md:23`. It passes when zero listed rows are allowed.
- **Trust the rendered list and skip per-row checks.** The list may be stale, and a rule with
  attributes may allow visibility but not the written attribute. It also makes the endpoint
  dependent on the client not tampering with ids.
- **Return a signed list of ids from `prepare` and treat it as a capability.** A signed list proves
  which ids the server sent, not that the actor may still change them. The records must be
  re-read and re-authorized in the committing transaction; the plan is only a version carrier.
- **Do the per-row checks without a transaction.** Checks can pass and writes can still partially
  fail; without one transaction the first write survives when the second fails.
- **Use `accessible_by` alone as the submit check.** It cannot express per-record decisions and it
  raises for block-only rules; it also returns rows the actor may see but not write.

## Open questions for review

- Should CanCanCan add a first-class `authorize!` variant for a collection (`authorize! :move,
  tasks`) that is explicitly all-of and raises on the first denial? The proof does this in
  application code today. A library primitive would make the intent harder to get wrong, but it
  needs a name and a contract for empty collections and for block-only rules.
- Should the version check be part of the library contract or remain application policy? The library
  has no `lock_version` concept today, and adding one would couple it to Active Record's optimistic
  locking.
- For targets: is `:accept_task` on the target the right action name, or should the application
  authorize the target through the same action as the member (`:move` with a nested subject)?
  The probe shows `can?(:move, target => task)` is a viable expression when the ability defines the
  foreign-key condition; the proof uses a separate action to keep the two decisions explicit.
- What is the right cap for a synchronous batch? This depends on the deployment's statement timeout
  and lock budget; the RFC argues for a cap but does not pick a number.
- Should the error contract distinguish a replay of the same batch (idempotency key) from a stale
  version? Without an idempotency key, a retried batch that already succeeded looks like a stale
  version because the versions changed. The application should decide this before shipping the
  endpoint.
