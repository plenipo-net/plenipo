package net.plenipo;

import java.util.Map;

/** A decision receipt that verified: its payload, and the members its disclosures reveal ({@code counterparty}, {@code account}). */
public record VerifiedReceipt(Map<String, Object> payload, Map<String, String> revealed) {}
