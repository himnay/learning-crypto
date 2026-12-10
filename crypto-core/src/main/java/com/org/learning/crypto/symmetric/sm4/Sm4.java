package com.org.learning.crypto.symmetric.sm4;

import com.org.learning.crypto.symmetric.BlockCipherGcm;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.SM4Engine;

/**
 * SM4 (GB/T 32907-2016, ISO/IEC 18033-3) in GCM mode, through Bouncy Castle: China's national block cipher,
 * first published as SMS4 for the WAPI wireless standard. 128-bit block and key, 32 rounds of an unbalanced
 * Feistel structure with a single 8-bit S-box and a linear diffusion step.
 *
 * <p>Chinese commercial cryptography requires it, with SM2 signatures and SM3 hashing. TLS 1.3 has SM4-GCM and
 * SM4-CCM suites (RFC 8998), the Linux kernel ships it, and some Arm and recent Intel CPUs have SM4 instructions.
 * No practical attack on the full cipher is known (as of 2026). Not in the JDK (as of Java 27).
 */
public final class Sm4 extends BlockCipherGcm {

    public static final int KEY_LENGTH = 16;

    public Sm4(byte[] key) {
        if (key.length != KEY_LENGTH) { // Java 25+: checks may precede super()
            throw new IllegalArgumentException("SM4 keys are 16 bytes, got " + key.length);
        }
        super(key);
    }

    /** One raw 16-byte block through SM4: the primitive, for test vectors. */
    public static byte[] encryptBlock(byte[] key, byte[] block) {
        return encryptBlock(new SM4Engine(), key, block);
    }

    @Override
    protected BlockCipher newEngine() {
        return new SM4Engine();
    }

    @Override
    public String algorithm() {
        return "SM4/GCM/NoPadding";
    }
}
