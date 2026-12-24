package com.org.learning.crypto.common;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * Small byte-array helpers shared by every package, so the algorithm classes stay about the algorithm.
 */
public final class Bytes {

    /**
     * One shared CSPRNG. {@code new SecureRandom()} picks the platform's non-blocking source (NativePRNG on
     * Linux, fed by /dev/urandom). {@code SecureRandom.getInstanceStrong()} can block on Linux, so keep it out
     * of request paths. {@code java.util.Random} is predictable: never use it for keys, salts, IVs or nonces.
     */
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();

    private Bytes() {
    }

    /** {@code length} bytes from the CSPRNG: use it for keys, salts, IVs and nonces. */
    public static byte[] random(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    public static byte[] concat(byte[]... parts) {
        int length = 0;
        for (byte[] part : parts) {
            length += part.length;
        }
        byte[] out = new byte[length];
        int offset = 0;
        for (byte[] part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }

    /** XOR of two arrays of the same length. */
    public static byte[] xor(byte[] a, byte[] b) {
        if (a.length != b.length) {
            throw new IllegalArgumentException("length mismatch: " + a.length + " vs " + b.length);
        }
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            out[i] = (byte) (a[i] ^ b[i]);
        }
        return out;
    }

    /** A copy of {@code data} with one bit flipped: bit 0 is the lowest bit of byte 0. */
    public static byte[] withBitFlipped(byte[] data, int bit) {
        byte[] copy = data.clone();
        copy[bit / 8] ^= (byte) (1 << (bit % 8));
        return copy;
    }

    /** How many bit positions differ between two arrays of the same length (their Hamming distance). */
    public static int differingBits(byte[] a, byte[] b) {
        byte[] diff = xor(a, b);
        int count = 0;
        for (byte d : diff) {
            count += Integer.bitCount(d & 0xff);
        }
        return count;
    }

    public static String hex(byte[] bytes) {
        return HEX.formatHex(bytes);
    }

    /** Parses hex and ignores whitespace, so long test vectors can be wrapped the way the RFCs print them. */
    public static byte[] fromHex(String hex) {
        return HEX.parseHex(hex.replaceAll("\\s", ""));
    }

    public static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * A password as UTF-8. The caller wipes the result after use; the encoder's buffer, a second copy of the
     * password, is wiped here. It has room for the longest encoding (3 bytes per char), because
     * {@code Charset.encode} leaves an unwiped copy behind each time its buffer has to grow.
     */
    public static byte[] utf8(char[] password) {
        ByteBuffer encoded = ByteBuffer.allocate(3 * password.length);
        StandardCharsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .encode(CharBuffer.wrap(password), encoded, true);
        byte[] bytes = Arrays.copyOf(encoded.array(), encoded.position());
        Arrays.fill(encoded.array(), (byte) 0);
        return bytes;
    }

    public static String utf8String(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }
}
