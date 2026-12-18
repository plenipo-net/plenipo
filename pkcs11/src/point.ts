import { createPublicKey } from 'node:crypto';

/** CKA_EC_POINT is a DER OCTET STRING around the uncompressed point; some tokens return the bare point. */
export function uncompressedPoint(ecPoint: Uint8Array): Uint8Array {
  const p = ecPoint.length === 67 && ecPoint[0] === 0x04 && ecPoint[1] === 0x41 ? ecPoint.subarray(2) : ecPoint;
  if (p.length !== 65 || p[0] !== 0x04) throw new Error('CKA_EC_POINT is not an uncompressed P-256 point');
  return p;
}

/** The P-256 public JWK of an uncompressed point, refused unless the point is on the curve. */
export function p256Jwk(point: Uint8Array): { kty: 'EC'; crv: 'P-256'; x: string; y: string } {
  const jwk = {
    kty: 'EC' as const,
    crv: 'P-256' as const,
    x: Buffer.from(point.subarray(1, 33)).toString('base64url'),
    y: Buffer.from(point.subarray(33, 65)).toString('base64url'),
  };
  createPublicKey({ key: jwk, format: 'jwk' }); // throws when the point is not on P-256
  return jwk;
}
