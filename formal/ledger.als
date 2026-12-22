/*
 * The spending ledger as a state machine (src/stores/postgres.ts, src/stores/redis.ts, docs/stores.md).
 *
 * A reservation is created by an ALLOW (reserve), may be settled by the service (commit, release), may be
 * expired by the sweep (sweepExpired) and may be settled by a reconciliation (reconcile). Every operation is
 * one atomic step, as each is one SQL statement or one Lua script in the stores; any interleaving of steps is
 * allowed, which covers several verifier instances, duplicated or late messages and a sweep at any time.
 *
 * Next to the ledger the model keeps what the store cannot see: whether the action behind a reservation ran
 * (its fate). The service reports truthfully what it knows: commit only after the action ran, release only once
 * it certainly did not run, and a reconciliation states what happened; a release that arrives after the sweep
 * may be stale. A reservation counts under every key it names, as a payment counts under every mandate of its
 * chain. See formal/README.md for what is checked and what is not modelled.
 *
 * Check with formal/check.sh (Alloy 6.2.0).
 */
module ledger

abstract sig State {}
one sig Free, Pending, Committed, Released, ExpiredSpent extends State {}

abstract sig Fate {}
one sig Open, Ran, NotRan extends Fate {}

/** A mandate key of the ledger, with the total of that mandate if it has one. */
sig Key {
  total: lone Int,
  var pending: one Int,
  var committed: one Int,
}

sig Reservation {
  keys: some Key,
  amount: one Int,
  var state: one State,
  var fate: one Fate,
}

fact data {
  all r: Reservation | r.amount > 0 and r.amount <= 2
  all k: Key | some k.total implies k.total >= 0 and k.total <= 3
}

pred init {
  all r: Reservation | r.state = Free and r.fate = Open
  all k: Key | k.pending = 0 and k.committed = 0
}

-- What a key holds, from the reservations.
fun pendingOf[k: Key]: Int { sum r: state.Pending & keys.k | r.amount }
fun countedOf[k: Key]: Int { sum r: state.(Committed + ExpiredSpent) & keys.k | r.amount }
fun movedOf[k: Key]: Int { sum r: fate.Ran & keys.k | r.amount }

-- Frame conditions.
pred keysUnchanged[ks: set Key] { all k: ks | k.pending' = k.pending and k.committed' = k.committed }
pred othersUnchanged[r: Reservation] {
  all x: Reservation - r | x.state' = x.state and x.fate' = x.fate
  keysUnchanged[Key - r.keys]
}
pred move[r: Reservation, s: State, dp, dc: Int] {
  r.state' = s
  r.fate' = r.fate
  all k: r.keys | k.pending' = k.pending.plus[dp] and k.committed' = k.committed.plus[dc]
  othersUnchanged[r]
}
pred same[r: Reservation] { r.state' = r.state and r.fate' = r.fate and keysUnchanged[r.keys] and othersUnchanged[r] }

-- reserve: refused unless every total of its keys still has room for the amount.
pred reserve[r: Reservation] {
  r.state = Free and r.fate = Open
  all k: r.keys | some k.total implies k.committed.plus[k.pending].plus[r.amount] <= k.total
  move[r, Pending, r.amount, 0]
}

-- The world: after an ALLOW the action runs, or the service learns that it will not.
pred act[r: Reservation] {
  r.state != Free and r.fate = Open
  r.fate' = Ran and r.state' = r.state
  keysUnchanged[r.keys] and othersUnchanged[r]
}
pred abandon[r: Reservation] {
  r.state != Free and r.fate = Open
  r.fate' = NotRan and r.state' = r.state
  keysUnchanged[r.keys] and othersUnchanged[r]
}

-- The settle function of the stores, one branch per row of its table.
pred commit[r: Reservation] {
  r.state = Pending implies move[r, Committed, r.amount.negate, r.amount]
  else r.state = ExpiredSpent implies move[r, Committed, 0, 0]
  else r.state = Released implies move[r, Committed, 0, r.amount]
  else same[r]
}
pred release[r: Reservation] {
  r.state = Pending implies move[r, Released, r.amount.negate, 0]
  else same[r]
}
pred notExecuted[r: Reservation] {
  r.state = Pending implies move[r, Released, r.amount.negate, 0]
  else r.state = ExpiredSpent implies move[r, Released, 0, r.amount.negate]
  else same[r]
}

-- Who calls them: the service, truthfully, as often as it likes; the sweep; a truthful reconciliation.
pred serviceCommits[r: Reservation] { r.fate = Ran and commit[r] }
pred serviceReleases[r: Reservation] { r.fate = NotRan and release[r] }
pred sweep[r: Reservation] { r.state = Pending and move[r, ExpiredSpent, r.amount.negate, r.amount] }
pred reconcile[r: Reservation] { (r.fate = Ran and commit[r]) or (r.fate = NotRan and notExecuted[r]) }

-- A release that arrives after the sweep may be stale or a guess (a gateway that releases on a 4xx after a
-- timeout): nobody can tell whether the action ran. The stores answer it by changing nothing.
pred lateRelease[r: Reservation] { r.state = ExpiredSpent and release[r] }

pred stutter { (all r: Reservation | r.state' = r.state and r.fate' = r.fate) and keysUnchanged[Key] }

pred step {
  stutter or some r: Reservation |
    reserve[r] or act[r] or abandon[r] or serviceCommits[r] or serviceReleases[r] or sweep[r] or reconcile[r] or lateRelease[r]
}

/** Every behaviour of the ledger: from empty, any interleaving of steps. */
pred traces { init and always step }

-- The invariant: what the ledger rows and the reservations must always say of each other.
pred inv {
  -- The rows equal what the reservations say.
  all k: Key | k.pending = pendingOf[k] and k.committed = countedOf[k]
  -- What a key counts stays within its total.
  all k: Key | some k.total implies k.committed.plus[k.pending] <= k.total
  all r: Reservation {
    r.state = Free implies r.fate = Open
    r.fate = Open implies r.state in Free + Pending + ExpiredSpent
    -- Under-counting is the unsafe error: an action that ran is always counted.
    r.fate = Ran implies r.state in Pending + Committed + ExpiredSpent
    r.state = Released implies r.fate = NotRan
    r.state = Committed implies r.fate = Ran
  }
}

-- By induction, for traces of any length: the invariant holds in the initial state and every step keeps it.
-- The checks of one step start from an arbitrary state, not from init, so they cover every reachable state
-- whatever the number of steps.
assert InvHoldsInitially { init implies inv }
assert InvIsKept { (inv and step) implies after inv }

-- What the invariant gives: an action that ran is counted, and the money moved under a key stays within its total.
assert InvGivesTheProperties {
  inv implies {
    all r: Reservation | r.fate = Ran implies r.state in Pending + Committed + ExpiredSpent
    all k: Key | some k.total implies movedOf[k] <= k.total
  }
}

-- No step gives back a committed reservation, and none moves an expired one but a commit or a reconciliation.
assert CommittedIsFinal { all r: Reservation | (r.state = Committed and step) implies after r.state = Committed }
assert ExpiredSpentWaitsForReconciliation {
  all r: Reservation | (r.state = ExpiredSpent and step and after r.state != ExpiredSpent) implies
    (r.fate = Ran and after r.state = Committed) or (r.fate = NotRan and after r.state = Released and notExecuted[r])
}

check InvHoldsInitially for 3 Reservation, 2 Key, 4 Int, 1 steps
check InvIsKept for 3 Reservation, 2 Key, 4 Int, 2 steps
check InvGivesTheProperties for 3 Reservation, 2 Key, 4 Int, 1 steps
check CommittedIsFinal for 3 Reservation, 2 Key, 4 Int, 2 steps
check ExpiredSpentWaitsForReconciliation for 3 Reservation, 2 Key, 4 Int, 2 steps

-- A cross-check by bounded model checking from the initial state, on every trace up to ten steps.
assert RanIsCountedOnTraces {
  traces implies always all r: Reservation | r.fate = Ran implies r.state in Pending + Committed + ExpiredSpent
}
check RanIsCountedOnTraces for 3 Reservation, 2 Key, 4 Int, 1..10 steps

-- Not vacuous: a run where two reservations share a key with a total, one is swept, both actions run and
-- both end committed, and a third is refused for lack of room.
run SweptThenCommitted {
  traces
  some disj a, b, c: Reservation, k: Key | k in a.keys & b.keys & c.keys and some k.total and
    eventually (a.state = Committed and b.state = Committed and once b.state = ExpiredSpent and c.state = Free
      and k.committed.plus[c.amount] > k.total)
} for 3 Reservation, 2 Key, 4 Int, 1..10 steps expect 1
