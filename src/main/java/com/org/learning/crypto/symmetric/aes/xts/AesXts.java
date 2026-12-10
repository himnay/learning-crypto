package com.org.learning.crypto.symmetric.aes.xts;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.symmetric.aes.AesBlock;

import java.util.Arrays;

/**
 * AES-XTS (IEEE 1619, NIST SP 800-38E), built by hand on the AES block: the standard mode for <b>disk and storage
 * encryption</b>, used by BitLocker, FileVault 2, LUKS/dm-crypt, VeraCrypt and Android and Apple file encryption.
 *
 * <p>A disk sector must encrypt to exactly the same size, so there is no room for a nonce or a tag. The sector
 * number does the nonce's job, as a "tweak":
 * <pre>
 *   T₀ = AES(K2, sector number)              one tweak per sector, from the second half of the key
 *   Tⱼ = Tⱼ₋₁ · α in GF(2¹²⁸)                 one per 16-byte block: a shift and a conditional XOR
 *   Cⱼ = AES(K1, Pⱼ ⊕ Tⱼ) ⊕ Tⱼ                XEX: XOR, encrypt, XOR
 * </pre>
 * The same plaintext encrypts differently in every sector and at every block position, so ECB-style patterns
 * vanish. A partial last block uses <b>ciphertext stealing</b>: it borrows the tail of the previous ciphertext
 * block, so the output is exactly as long as the input (which must be at least 16 bytes).
 *
 * <p>What XTS does not give: authentication. A changed ciphertext block decrypts to 16 random-looking bytes with
 * no error, and someone who sees the disk twice learns which blocks changed. It is the best that fits a format
 * with no spare bytes; files and messages should use an AEAD. The JDK has no XTS (as of Java 27).
 */
public final class AesXts {

    private static final int BLOCK = AesBlock.BLOCK_BYTES;

    private final byte[] dataKey;
    private final byte[] tweakKey;

    /** @param key 32 bytes (AES-128-XTS) or 64 bytes (AES-256-XTS): data key ‖ tweak key, which must differ */
    public AesXts(byte[] key) {
        if (key.length != 32 && key.length != 64) {
            throw new IllegalArgumentException("XTS keys are 32 or 64 bytes (two AES keys), got " + key.length);
        }
        dataKey = Arrays.copyOf(key, key.length / 2);
        tweakKey = Arrays.copyOfRange(key, key.length / 2, key.length);
        if (Arrays.equals(dataKey, tweakKey)) {
            // FIPS 140 implementation guidance requires distinct halves, and OpenSSL refuses equal ones too
            throw new IllegalArgumentException("the two halves of an XTS key must differ");
        }
    }

    public byte[] encryptSector(long sector, byte[] plaintext) {
        return process(true, sector, plaintext);
    }

    public byte[] decryptSector(long sector, byte[] ciphertext) {
        return process(false, sector, ciphertext);
    }

    private byte[] process(boolean encrypt, long sector, byte[] input) {
        if (input.length < BLOCK) {
            throw new IllegalArgumentException("XTS needs at least one full 16-byte block, got " + input.length);
        }
        AesBlock aes = new AesBlock(dataKey);
        byte[] tweak = new AesBlock(tweakKey).encrypt(littleEndian(sector));
        byte[] out = new byte[input.length];
        int tail = input.length % BLOCK;
        int plainBlocks = input.length / BLOCK - (tail == 0 ? 0 : 1); // the last full block is stolen from if tail > 0

        for (int j = 0; j < plainBlocks; j++) {
            byte[] block = xex(aes, encrypt, Arrays.copyOfRange(input, j * BLOCK, (j + 1) * BLOCK), tweak);
            System.arraycopy(block, 0, out, j * BLOCK, BLOCK);
            tweak = timesAlpha(tweak);
        }
        if (tail != 0) {
            int last = plainBlocks * BLOCK; // offset of the last full block; the partial block follows it
            // encryption uses tweaks Tm then Tm+1; decryption must undo them in the opposite order
            byte[] firstTweak = encrypt ? tweak : timesAlpha(tweak);
            byte[] secondTweak = encrypt ? timesAlpha(tweak) : tweak;
            byte[] stolen = xex(aes, encrypt, Arrays.copyOfRange(input, last, last + BLOCK), firstTweak);
            byte[] combined = Bytes.concat(Arrays.copyOfRange(input, last + BLOCK, input.length),
                    Arrays.copyOfRange(stolen, tail, BLOCK));
            System.arraycopy(xex(aes, encrypt, combined, secondTweak), 0, out, last, BLOCK);
            System.arraycopy(stolen, 0, out, last + BLOCK, tail);
        }
        return out;
    }

    /** XEX on one block: XOR the tweak, run AES, XOR the tweak again. */
    private static byte[] xex(AesBlock aes, boolean encrypt, byte[] block, byte[] tweak) {
        byte[] whitened = Bytes.xor(block, tweak);
        return Bytes.xor(encrypt ? aes.encrypt(whitened) : aes.decrypt(whitened), tweak);
    }

    /**
     * Multiplication by α (that is, x) in GF(2¹²⁸), with XTS's little-endian byte order: shift the 128-bit number
     * left by one bit; if a 1 fell off the top, XOR 0x87 into the lowest byte. CMAC's {@code dbl} is the same
     * operation with the bytes in the opposite order.
     */
    static byte[] timesAlpha(byte[] tweak) {
        byte[] out = new byte[BLOCK];
        int carry = 0;
        for (int i = 0; i < BLOCK; i++) {
            int b = tweak[i] & 0xff;
            out[i] = (byte) ((b << 1) | carry);
            carry = b >>> 7;
        }
        if (carry != 0) {
            out[0] ^= (byte) 0x87;
        }
        return out;
    }

    /** The sector number as a 16-byte little-endian integer, as IEEE 1619 encodes the data unit number. */
    private static byte[] littleEndian(long sector) {
        byte[] out = new byte[BLOCK];
        for (int i = 0; i < 8; i++) {
            out[i] = (byte) (sector >>> (8 * i));
        }
        return out;
    }
}
