package net.plenipo.verifier;

/** The verifier's own registry of revoked mandates, by id. */
public interface RevocationRegistry {
    boolean isRevoked(String mandateId);
}
