package net.plenipo;

import java.math.BigInteger;
import java.security.spec.ECFieldFp;
import java.security.spec.ECPoint;

/** P-256 point arithmetic, used only to derive the public key of a private key read from PEM. */
final class Curve {
    private static final BigInteger P = ((ECFieldFp) Keys.P256.getCurve().getField()).getP();
    private static final BigInteger A = Keys.P256.getCurve().getA();
    private static final BigInteger THREE = BigInteger.valueOf(3);

    private Curve() {}

    /** d * G, by a Montgomery ladder over all 256 bits. */
    static ECPoint multiplyG(BigInteger d) {
        ECPoint r0 = ECPoint.POINT_INFINITY;
        ECPoint r1 = Keys.P256.getGenerator();
        for (int i = 255; i >= 0; i--) {
            if (d.testBit(i)) {
                r0 = add(r0, r1);
                r1 = add(r1, r1);
            } else {
                r1 = add(r0, r1);
                r0 = add(r0, r0);
            }
        }
        return r0;
    }

    private static ECPoint add(ECPoint p, ECPoint q) {
        if (p.equals(ECPoint.POINT_INFINITY)) return q;
        if (q.equals(ECPoint.POINT_INFINITY)) return p;
        BigInteger x1 = p.getAffineX(), y1 = p.getAffineY(), x2 = q.getAffineX(), y2 = q.getAffineY();
        BigInteger l;
        if (x1.equals(x2)) {
            if (!y1.equals(y2) || y1.signum() == 0) return ECPoint.POINT_INFINITY;
            l = x1.pow(2).multiply(THREE).add(A).multiply(y1.shiftLeft(1).modInverse(P)).mod(P);
        } else {
            l = y2.subtract(y1).multiply(x2.subtract(x1).modInverse(P)).mod(P);
        }
        BigInteger x3 = l.pow(2).subtract(x1).subtract(x2).mod(P);
        BigInteger y3 = l.multiply(x1.subtract(x3)).subtract(y1).mod(P);
        return new ECPoint(x3, y3);
    }
}
