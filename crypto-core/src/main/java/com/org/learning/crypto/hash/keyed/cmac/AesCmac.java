package com.org.learning.crypto.hash.keyed.cmac;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.keyed.MacFunction;
import com.org.learning.crypto.symmetric.aes.AesBlock;

import java.util.Arrays;

/**
 * AES-CMAC (NIST SP 800-38B, RFC 4493), built by hand on the AES block: the standard MAC made from a block cipher
 * instead of a hash. Used where AES is available and a hash-based MAC is not wanted: smart-card secure channels
 * (GlobalPlatform SCP03), IPsec (AES-CMAC-96), Wi-Fi management frames (BIP), LoRaWAN and Bluetooth mesh, and
 * inside AES-SIV.
 *
 * <p>It is CBC-MAC (encrypt each block XORed with the previous output, keep the last output) plus one fix. Raw
 * CBC-MAC is only safe when every message has the same length: two tags are enough to forge a third message
 * ({@link CbcMacForgery}). CMAC XORs the last block with a secret subkey before the final encryption:
 * <pre>
 *   L  = AES(K, 0¹²⁸)
 *   K1 = dbl(L)      last block complete
 *   K2 = dbl(K1)     last block partial: pad it with 0x80 0x00 … first
 *   dbl(x) = x shifted left one bit, XORed with 0x87 if a 1 fell off the top   (×2 in GF(2¹²⁸))
 * </pre>
 * The JDK has no CMAC (as of Java 27); Bouncy Castle's {@code CMac} gives the same tags, as the tests check.
 */
public final class AesCmac implements MacFunction {

    public static final int TAG_LENGTH = 16;
    private static final int BLOCK = AesBlock.BLOCK_BYTES;

    private final byte[] key;

    /** @param key 16, 24 or 32 bytes */
    public AesCmac(byte[] key) {
        new AesBlock(key); // validates the key length now rather than on first use
        this.key = key.clone();
    }

    @Override
    public String algorithm() {
        return "AES-CMAC";
    }

    @Override
    public byte[] tag(byte[] message) {
        AesBlock aes = new AesBlock(key);
        byte[] k1 = dbl(aes.encrypt(new byte[BLOCK]));
        byte[] k2 = dbl(k1);

        int blocks = Math.max(1, (message.length + BLOCK - 1) / BLOCK);
        byte[] chain = new byte[BLOCK];
        for (int i = 0; i < blocks - 1; i++) {
            chain = aes.encrypt(Bytes.xor(chain, Arrays.copyOfRange(message, i * BLOCK, (i + 1) * BLOCK)));
        }
        byte[] last = Arrays.copyOfRange(message, (blocks - 1) * BLOCK, message.length);
        byte[] finalBlock = last.length == BLOCK ? Bytes.xor(last, k1) : Bytes.xor(pad(last), k2);
        return aes.encrypt(Bytes.xor(chain, finalBlock));
    }

    /**
     * Doubling in GF(2¹²⁸) with the big-endian bit order of CMAC and SIV: shift the 128-bit block left by one; if
     * the top bit was set, XOR the constant 0x87 (from the field polynomial x¹²⁸ + x⁷ + x² + x + 1) into the low
     * byte. Public because AES-SIV's S2V uses it as well.
     */
    public static byte[] dbl(byte[] block) {
        byte[] out = new byte[BLOCK];
        for (int i = 0; i < BLOCK - 1; i++) {
            out[i] = (byte) ((block[i] << 1) | ((block[i + 1] & 0xff) >>> 7));
        }
        out[BLOCK - 1] = (byte) (block[BLOCK - 1] << 1);
        if ((block[0] & 0x80) != 0) {
            out[BLOCK - 1] ^= (byte) 0x87;
        }
        return out;
    }

    /** 10* padding to a full block: a single 1 bit, then zeros. */
    public static byte[] pad(byte[] partial) {
        byte[] out = Arrays.copyOf(partial, BLOCK);
        out[partial.length] = (byte) 0x80;
        return out;
    }
}
