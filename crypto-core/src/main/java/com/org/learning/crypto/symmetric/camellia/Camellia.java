package com.org.learning.crypto.symmetric.camellia;

import com.org.learning.crypto.symmetric.BlockCipherGcm;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.CamelliaEngine;

/**
 * Camellia (Mitsubishi and NTT, 2000) in GCM mode, through Bouncy Castle: a 128-bit block cipher with the same
 * interface as AES (128-, 192- or 256-bit keys) and comparable security and speed. A Feistel network of 18 rounds
 * (24 for longer keys) with key-dependent FL layers every six rounds.
 *
 * <p>Approved by NESSIE (EU), CRYPTREC (Japan) and ISO/IEC 18033-3; TLS has Camellia suites (RFC 5932, and GCM in
 * RFC 6367), and OpenSSL, GnuPG and the Linux kernel ship it. No practical attack on the full cipher is known
 * (as of 2026). It is the usual "not AES" choice, mostly in Japan. Not in the JDK (as of Java 27).
 */
public final class Camellia extends BlockCipherGcm {

    /** @param key 16, 24 or 32 bytes */
    public Camellia(byte[] key) {
        if (key.length != 16 && key.length != 24 && key.length != 32) { // Java 25+: checks may precede super()
            throw new IllegalArgumentException("Camellia keys are 16, 24 or 32 bytes, got " + key.length);
        }
        super(key);
    }

    /** One raw 16-byte block through Camellia: the primitive, for test vectors. */
    public static byte[] encryptBlock(byte[] key, byte[] block) {
        return encryptBlock(new CamelliaEngine(), key, block);
    }

    @Override
    protected BlockCipher newEngine() {
        return new CamelliaEngine();
    }

    @Override
    public String algorithm() {
        return "Camellia/GCM/NoPadding";
    }
}
