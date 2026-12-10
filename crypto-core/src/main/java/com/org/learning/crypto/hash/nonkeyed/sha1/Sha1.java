package com.org.learning.crypto.hash.nonkeyed.sha1;

import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.hash.nonkeyed.HashFunction;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * SHA-1 (FIPS 180, 1995): 160-bit digest, Merkle–Damgård like MD5 and SHA-2.
 *
 * <p><b>Deprecated for security.</b> SHAttered (Google and CWI, 2017) produced two different PDFs with the same
 * SHA-1 for about 2^63 work. Chosen-prefix collisions ("SHA-1 is a Shambles", 2020) cost about US$45k. Browsers
 * stopped trusting SHA-1 certificates in 2017 and NIST retires SHA-1 completely by 2030 (as of 2026).
 *
 * <p>HMAC-SHA1 is still unbroken: HMAC needs the hash to behave as a pseudo-random function, not to be
 * collision resistant. That is why TOTP authenticator apps still default to HMAC-SHA1 (RFC 6238).
 */
public final class Sha1 implements HashFunction {

    public static final String ALGORITHM = "SHA-1";

    @Override
    public String algorithm() {
        return ALGORITHM;
    }

    @Override
    public int digestLength() {
        return 20;
    }

    @Override
    public byte[] hash(byte[] message) {
        try {
            return MessageDigest.getInstance(ALGORITHM).digest(message);
        } catch (NoSuchAlgorithmException e) {
            throw new CryptoException("every JDK must ship " + ALGORITHM, e);
        }
    }
}
