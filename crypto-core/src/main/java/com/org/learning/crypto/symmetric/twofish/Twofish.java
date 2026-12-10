package com.org.learning.crypto.symmetric.twofish;

import com.org.learning.crypto.symmetric.BlockCipherGcm;
import org.bouncycastle.crypto.BlockCipher;
import org.bouncycastle.crypto.engines.TwofishEngine;

/**
 * Twofish (Schneier, Kelsey, Whiting, Wagner, Hall and Ferguson, 1998) in GCM mode, through Bouncy Castle:
 * Blowfish's successor and one of the five AES finalists. 128-bit block, 128-, 192- or 256-bit keys, a 16-round
 * Feistel network with key-dependent S-boxes and an MDS matrix for diffusion.
 *
 * <p>Rijndael became AES on speed and simplicity in hardware and small devices, not because Twofish was broken: no
 * attack on full Twofish is known (as of 2026). You meet it in VeraCrypt volumes (alone or cascaded with AES and
 * Serpent), KeePassXC databases and GnuPG. No standard pairs Twofish with GCM; it is used here because GCM works
 * with any 128-bit block cipher. Not in the JDK (as of Java 27).
 */
public final class Twofish extends BlockCipherGcm {

    /** @param key 16, 24 or 32 bytes */
    public Twofish(byte[] key) {
        if (key.length != 16 && key.length != 24 && key.length != 32) { // Java 25+: checks may precede super()
            throw new IllegalArgumentException("Twofish keys are 16, 24 or 32 bytes, got " + key.length);
        }
        super(key);
    }

    /** One raw 16-byte block through Twofish: the primitive, for test vectors. */
    public static byte[] encryptBlock(byte[] key, byte[] block) {
        return encryptBlock(new TwofishEngine(), key, block);
    }

    @Override
    protected BlockCipher newEngine() {
        return new TwofishEngine();
    }

    @Override
    public String algorithm() {
        return "Twofish/GCM/NoPadding";
    }
}
