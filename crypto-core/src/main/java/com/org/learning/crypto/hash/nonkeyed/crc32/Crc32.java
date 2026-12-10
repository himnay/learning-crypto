package com.org.learning.crypto.hash.nonkeyed.crc32;

import java.util.zip.CRC32C;

/**
 * CRC-32 (IEEE 802.3), built by hand: the checksum in Ethernet frames, ZIP, gzip and PNG. A checksum,
 * <b>not</b> a cryptographic hash. It is the remainder of dividing the message, read as a polynomial over GF(2),
 * by the generator 0x04C11DB7 (0xEDB88320 bit-reflected, as computed here), with the register starting at and
 * finally XORed with 0xFFFFFFFF.
 *
 * <p>Very good at catching accidents: every error burst up to 32 bits long and, in frames of Ethernet size, any
 * combination of up to three flipped bits. Useless against an attacker, because it is linear: for equal-length inputs,
 * {@code crc(a ⊕ b) = crc(a) ⊕ crc(b) ⊕ crc(zeros)}. Anyone can change a message and then fix the checksum
 * ({@link CrcForgery}). For integrity against people, use a MAC; for content addressing, a cryptographic hash.
 *
 * <p>CRC-32C (the Castagnoli polynomial, with a dedicated SSE 4.2 instruction) is the variant in iSCSI, ext4,
 * Btrfs, Kafka record batches and Google Cloud Storage; {@link #crc32c} uses the JDK's accelerated one.
 */
public final class Crc32 {

    /** Entry i is the CRC register contribution of byte i: eight steps of shift-and-conditionally-XOR. */
    static final int[] TABLE = new int[256];

    static {
        for (int i = 0; i < 256; i++) {
            int c = i;
            for (int bit = 0; bit < 8; bit++) {
                c = (c & 1) != 0 ? (c >>> 1) ^ 0xEDB88320 : c >>> 1;
            }
            TABLE[i] = c;
        }
    }

    private Crc32() {
    }

    /** CRC-32 of {@code data}, the same value as {@link java.util.zip.CRC32}. */
    public static int crc32(byte[] data) {
        return ~update(0xFFFFFFFF, data);
    }

    /** CRC-32C through the JDK, which uses the CPU's CRC32 instruction where it exists. */
    public static int crc32c(byte[] data) {
        CRC32C crc = new CRC32C();
        crc.update(data);
        return (int) crc.getValue();
    }

    /** Feeds bytes through the register, one table lookup per byte. */
    static int update(int register, byte[] data) {
        for (byte b : data) {
            register = TABLE[(register ^ b) & 0xff] ^ (register >>> 8);
        }
        return register;
    }
}
