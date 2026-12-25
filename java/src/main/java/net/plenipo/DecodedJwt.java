package net.plenipo;

import java.util.Map;

/** The header and payload of a compact JWS, decoded without checking the signature. */
public record DecodedJwt(Map<String, Object> header, Map<String, Object> payload) {}
