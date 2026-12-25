package net.plenipo.verifier;

/** One limit a reservation counts against: a ledger key and its cap, null when the key has no cap. */
public record LedgerEntry(String key, Long total) {}
