/*
 * The attenuation rule of delegations (docs/spec.md section 4, src/scope.ts attenuationViolations, and the
 * delegation checks of src/verify.ts): every link is checked against its parent only. The model checks that
 * these local checks keep the whole chain inside its root, up to the five delegations a verifier accepts.
 *
 * Actions and payees are atoms here: the wildcard patterns of src/scope.ts (actionCovers, hostCovers) are
 * checked for transitivity by the property tests in test/formal-properties.test.ts, where strings are cheap.
 *
 * Check with formal/check.sh (Alloy 6.2.0).
 */
module attenuation

open util/integer

sig Action, Payee, Account, Currency, Catalog {}

abstract sig Kind {}
one sig PerOperation, Total, PerDay, PerWeek, PerMonth, MaxOperations, ConfirmAbove extends Kind {}

one sig Yes {}

sig Mandate {
  actions: some Action,
  -- `counterparties` and `accounts`: absent means unrestricted.
  payeesRestricted: lone Yes,
  payees: set Payee,
  accountsRestricted: lone Yes,
  accounts: set Account,
  -- `limits`: absent means no limits; the currency is there whenever some limit is.
  currency: lone Currency,
  limit: Kind -> lone Int,
  nbf: one Int,
  exp: one Int,
  maxDepth: one Int,
  principal: lone Yes,
  catalog: lone Catalog,
} {
  no payeesRestricted implies no payees
  no accountsRestricted implies no accounts
  some limit iff some currency
  all k: Kind | some limit[k] implies limit[k] >= 0
  nbf < exp
  maxDepth >= 0
}

/** One link, as the verifier checks it: the parent allows another hop and the child narrows it. */
pred narrows[child, parent: Mandate] {
  parent.maxDepth >= 1
  no child.principal
  no child.catalog
  child.actions in parent.actions
  some parent.payeesRestricted implies (some child.payeesRestricted and child.payees in parent.payees)
  some parent.accountsRestricted implies (some child.accountsRestricted and child.accounts in parent.accounts)
  some parent.limit implies {
    child.currency = parent.currency
    all k: parent.limit.Int | some child.limit[k] and child.limit[k] <= parent.limit[k]
  }
  child.nbf >= parent.nbf
  child.exp <= parent.exp
  child.maxDepth <= parent.maxDepth.minus[1]
}

/** What the root's authority means for any mandate below it, however far. */
pred within[leaf, root: Mandate, hops: Int] {
  no leaf.principal and no leaf.catalog
  leaf.actions in root.actions
  some root.payeesRestricted implies (some leaf.payeesRestricted and leaf.payees in root.payees)
  some root.accountsRestricted implies (some leaf.accountsRestricted and leaf.accounts in root.accounts)
  some root.limit implies (leaf.currency = root.currency and
    (all k: root.limit.Int | some leaf.limit[k] and leaf.limit[k] <= root.limit[k]))
  leaf.nbf >= root.nbf and leaf.exp <= root.exp
  hops <= root.maxDepth
  leaf.maxDepth <= root.maxDepth.minus[hops]
}

/** A chain: the root first, then up to five delegations, each checked against the one before it. */
one sig Chain { links: seq Mandate } {
  #links >= 2 and #links <= 6
  all i: links.inds - links.lastIdx | narrows[links[i.add[1]], links[i]]
}

assert ChainStaysWithinRoot {
  within[Chain.links.last, Chain.links.first, Chain.links.lastIdx]
}

-- The length of a chain is bounded by the depth the root allows, so a chain of n links needs max_depth n - 1.
assert DepthBoundsLength {
  Chain.links.lastIdx <= Chain.links.first.maxDepth
}

check ChainStaysWithinRoot for 6 Mandate, 3 Action, 3 Payee, 2 Account, 2 Currency, 1 Catalog, 6 seq, 5 Int
check DepthBoundsLength for 6 Mandate, 3 Action, 3 Payee, 2 Account, 2 Currency, 1 Catalog, 6 seq, 5 Int

-- Not vacuous: a chain of four links whose root restricts payees and has a total and a limit per month.
run FourLinks {
  #Chain.links = 4
  some Chain.links.first.payeesRestricted
  some Chain.links.first.limit[Total] and some Chain.links.first.limit[PerMonth]
} for 6 Mandate, 3 Action, 3 Payee, 2 Account, 2 Currency, 1 Catalog, 6 seq, 5 Int expect 1

-- The rule is needed: drop the limit check from one link and a leaf can exceed the root's total.
pred narrowsWithoutLimits[child, parent: Mandate] {
  parent.maxDepth >= 1 and no child.principal and no child.catalog and child.actions in parent.actions
  child.nbf >= parent.nbf and child.exp <= parent.exp and child.maxDepth <= parent.maxDepth.minus[1]
}
run LimitCheckIsNeeded {
  some disj p, c: Mandate | narrowsWithoutLimits[c, p] and some p.limit[Total] and
    (no c.limit[Total] or c.limit[Total] > p.limit[Total])
} for 6 Mandate, 3 Action, 3 Payee, 2 Account, 2 Currency, 1 Catalog, 6 seq, 5 Int expect 1
