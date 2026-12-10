package com.org.learning.crypto.hash.nonkeyed.crc32;

import com.org.learning.crypto.common.Bytes;

/**
 * Forges CRC-32: appends four bytes to any message so that the result has any CRC you choose. This is why a CRC
 * can never protect data from someone who wants to change it: edit the message, then fix the checksum.
 *
 * <p>How: each byte updates the register as {@code reg = TABLE[(reg ^ b) & 0xff] ^ (reg >>> 8)}. The top byte of
 * the 256 table entries is different for every index, so from the register we want at the end we can walk back
 * and read off which table index each of the last four steps must hit. Then walk forward from the real register
 * after the message and pick each patch byte so that {@code (reg ^ b) & 0xff} lands on that index. No search,
 * no brute force: four table lookups back, four forward.
 */
public final class CrcForgery {

    private static final int[] INDEX_BY_TOP_BYTE = new int[256];

    static {
        for (int i = 0; i < 256; i++) {
            INDEX_BY_TOP_BYTE[Crc32.TABLE[i] >>> 24] = i;
        }
    }

    private CrcForgery() {
    }

    /** {@code message} followed by four patch bytes; {@code Crc32.crc32} of the result is {@code targetCrc}. */
    public static byte[] forge(byte[] message, int targetCrc) {
        // backwards from the final register: which table index must each of the last four bytes select?
        int register = ~targetCrc;
        int[] index = new int[4];
        for (int k = 3; k >= 0; k--) {
            index[k] = INDEX_BY_TOP_BYTE[register >>> 24];
            register = (register ^ Crc32.TABLE[index[k]]) << 8;
        }
        // forwards from the register after the message: choose each byte to select its index
        int state = Crc32.update(0xFFFFFFFF, message);
        byte[] patch = new byte[4];
        for (int k = 0; k < 4; k++) {
            patch[k] = (byte) (state ^ index[k]);
            state = Crc32.TABLE[index[k]] ^ (state >>> 8);
        }
        return Bytes.concat(message, patch);
    }
}
