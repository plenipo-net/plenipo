# Formal models

Two Alloy 6 models of the parts of Plenipo that protect money, written for reviewers and auditors. They check
the rules on small scopes; `test/formal-properties.test.ts` checks the code that implements them on random
inputs, and runs in every build.

```sh
formal/check.sh                  # every model; downloads Alloy 6.2.0 from Maven Central and checks its SHA-256
formal/check.sh formal/ledger.als
```

Needs Java 17 or later. Each `check` must find no counterexample (UNSAT) and each `run` must find an instance
(SAT), which shows that the checks are not vacuous. All of it takes about a minute. The `formal` workflow runs it
when a model, the stores or the delegation code changes, and on demand.

## The spending ledger: `ledger.als`

The state machine of a reservation in the shared stores (`src/stores/postgres.ts`, `src/stores/redis.ts`): an ALLOW
reserves the amount under every mandate key of the chain (`reserve`), the service settles it (`commit`,
`release`), the sweep expires a reservation left pending past its TTL (`sweepExpired`, to `expired_spent`), and a
reconciliation states what happened (`reconcile`). Every operation is one atomic step, as each is one SQL statement
or one Lua script; any interleaving is allowed, which covers several verifier instances, duplicated and late
messages, and a sweep at any time.

Beside the ledger the model keeps what the store cannot see: whether the action behind a reservation ran. The
service reports it truthfully (commit after the action ran, release once it certainly did not), a reconciliation
states it, and a release that arrives after the sweep may be stale or a guess.

| Model | Code |
| --- | --- |
| `reserve` | `PostgresSpendingLedger.reserve`, SQL function `plenipo_ledger_reserve`; `InMemorySpendingLedger.reserve` |
| `commit`, `release` | `commit`, `release`, SQL function `plenipo_ledger_settle` (actions `commit`, `release`) |
| `notExecuted` | `reconcile(id, 'not_executed')`, the same SQL function (action `not_executed`) |
| `sweep` | `sweepExpired`, SQL function `plenipo_ledger_expire` |
| `Key.pending`, `Key.committed` | columns `pending` and `committed` of `plenipo_ledger`; `spent` is their sum |
| `Reservation.state` | column `state` of `plenipo_reservations` |

Checked, for 3 reservations over 2 keys (a payment counts under every mandate of its chain):

- **By induction, for traces of any length** (`InvHoldsInitially`, `InvIsKept`, `InvGivesTheProperties`): the
  ledger rows always equal what the reservations say; what a key counts stays within its total; an action that ran
  is always counted (under-counting is the unsafe error); a released reservation is one whose action did not run;
  and the money that moved under a key never exceeds its total.
- `CommittedIsFinal`: no step gives back a committed reservation.
- `ExpiredSpentWaitsForReconciliation`: an `expired_spent` reservation leaves that state only by a commit of an
  action that ran or a reconciliation of one that did not; a late release changes nothing.
- `RanIsCountedOnTraces`: the same as a cross-check by bounded model checking from the initial state, up to ten
  steps.
- `SweptThenCommitted` (run): a trace where a swept reservation is committed late and a third is refused for lack
  of room.

Seeded bugs these checks find (tried on 22/12/2026, not kept in the file): a release that gives back an
`expired_spent` reservation, a sweep that gives the amount back (the behaviour of schema version 1), a reserve that
ignores pending amounts, and a commit that forgets to count the amount.

Not modelled: purging settled reservations (`purgeSettled`), the legacy `expired` state of schema version 1, a
reconciliation that states the wrong outcome (the correction of a released reservation by a late commit exists for
that case, and counts the amount again even beyond a total), several currencies, and time: the sweep may happen at
any moment, which is more than the TTL allows.

## Delegation: `attenuation.als`

The attenuation rule (spec section 4, `attenuationViolations` in `src/scope.ts`, and the delegation checks of
`verifyAuthorization`) checks every link against its parent only. The model checks that these local checks keep
the whole chain inside its root, for chains of up to six mandates (a root and the five delegations a verifier
accepts): actions, payees and payee accounts, every limit (per operation, total, per day, week and month, number
of payments, confirmation threshold) with its currency, the validity window, and the depth. Only the root names a
principal or a catalog.

- `ChainStaysWithinRoot`: the leaf of any valid chain is within the root.
- `DepthBoundsLength`: a chain is never longer than the depth its root allows.
- `FourLinks` and `LimitCheckIsNeeded` (runs): a chain of four links exists, and without the limit check a link
  could raise the total of its parent.

Actions and payees are atoms here. Their wildcard patterns (`payments.*`, `*.example.com`) are covered by the
property tests: `actionCovers` and `hostCovers` are transitive, and `attenuationViolations` passes a grandchild
against the root whenever both of its links pass.

## Property tests: `test/formal-properties.test.ts`

- Transitivity of `actionCovers` and `hostCovers`, and of `attenuationViolations` over random chains drawn near
  their parents.
- The ledger state machine of `ledger.als` on the in-memory ledger (reserve, commit, release) and on the Postgres
  ledger over PGlite (also the sweep and reconciliation): after every random step, the amount each key counts, the
  state of each reservation and every refusal of `reserve` match the model, and the money moved stays within each
  total. Seeding the release of an `expired_spent` reservation in the SQL makes this test fail.
