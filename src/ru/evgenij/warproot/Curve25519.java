package ru.evgenij.warproot;
import java.math.BigInteger;
// Minimal X25519 (RFC 7748) for WARP key generation.
public class Curve25519 {
    static final BigInteger P = BigInteger.valueOf(2).pow(255).subtract(BigInteger.valueOf(19));
    static final BigInteger A24 = BigInteger.valueOf(121665);
    public static byte[] publicKey(byte[] priv) {
        byte[] u = new byte[32]; u[0] = 9;
        return scalarmult(priv, u);
    }
    static byte[] scalarmult(byte[] k, byte[] uBytes) {
        byte[] kk = k.clone();
        kk[0] &= 248; kk[31] &= 127; kk[31] |= 64;
        BigInteger x1 = decode(uBytes);
        BigInteger x2 = BigInteger.ONE, z2 = BigInteger.ZERO;
        BigInteger x3 = x1, z3 = BigInteger.ONE;
        int swap = 0;
        for (int t = 254; t >= 0; t--) {
            int bit = (kk[t >> 3] >> (t & 7)) & 1;
            swap ^= bit;
            if (swap == 1) {
                BigInteger tmp;
                tmp = x2; x2 = x3; x3 = tmp;
                tmp = z2; z2 = z3; z3 = tmp;
            }
            swap = bit;
            BigInteger a = x2.add(z2).mod(P), aa = a.multiply(a).mod(P);
            BigInteger b = x2.subtract(z2).mod(P), bb = b.multiply(b).mod(P);
            BigInteger e = aa.subtract(bb).mod(P);
            BigInteger c = x3.add(z3).mod(P), d = x3.subtract(z3).mod(P);
            BigInteger da = d.multiply(a).mod(P), cb = c.multiply(b).mod(P);
            x3 = da.add(cb).mod(P).pow(2).mod(P);
            z3 = x1.multiply(da.subtract(cb).mod(P).pow(2).mod(P)).mod(P);
            x2 = aa.multiply(bb).mod(P);
            z2 = e.multiply(aa.add(A24.multiply(e)).mod(P)).mod(P);
        }
        if (swap == 1) {
            BigInteger tmp;
            tmp = x2; x2 = x3; x3 = tmp;
            tmp = z2; z2 = z3; z3 = tmp;
        }
        BigInteger res = x2.multiply(z2.modPow(P.subtract(BigInteger.valueOf(2)), P)).mod(P);
        return encode(res);
    }
    static BigInteger decode(byte[] b) {
        byte[] r = new byte[33];
        for (int i = 0; i < 32; i++) r[32 - i] = b[i];
        r[1] &= 0x7f;
        return new BigInteger(r);
    }
    static byte[] encode(BigInteger v) {
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            out[i] = v.and(BigInteger.valueOf(0xff)).byteValue();
            v = v.shiftRight(8);
        }
        return out;
    }
}
