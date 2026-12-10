package com.org.learning.crypto.hash.nonkeyed.ripemd160;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha2;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * How a classic Bitcoin address (pay-to-public-key-hash, the addresses starting with "1") is built from a public
 * key: two hashes, a version byte and a checksum.
 * <pre>
 *   HASH160  = RIPEMD-160(SHA-256(public key))      20 bytes, shorter than the 33-byte compressed key
 *   payload  = 0x00 (main network) ‖ HASH160
 *   checksum = first 4 bytes of SHA-256(SHA-256(payload))
 *   address  = Base58(payload ‖ checksum)
 * </pre>
 * Hashing the key keeps the public key itself private until coins are spent. The double-SHA-256 checksum catches
 * typing mistakes: a wrong character fails the check instead of sending money to an address nobody controls.
 * Base58 leaves out 0, O, I and l, which are easy to confuse when copied by hand.
 */
public final class BitcoinAddress {

    private static final String ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    private static final BigInteger BASE = BigInteger.valueOf(58);
    private static final byte MAIN_NETWORK = 0x00;

    private BitcoinAddress() {
    }

    /** RIPEMD-160 of SHA-256: the 20-byte public-key hash inside the address. */
    public static byte[] hash160(byte[] publicKey) {
        return new Ripemd160().hash(Sha2.SHA_256.hash(publicKey));
    }

    /** The pay-to-public-key-hash address for a public key (33-byte compressed or 65-byte uncompressed). */
    public static String fromPublicKey(byte[] publicKey) {
        byte[] payload = Bytes.concat(new byte[]{MAIN_NETWORK}, hash160(publicKey));
        return base58(Bytes.concat(payload, checksum(payload)));
    }

    /** Whether the address decodes to 25 bytes and its 4-byte checksum matches. */
    public static boolean isValid(String address) {
        byte[] decoded;
        try {
            decoded = decodeBase58(address);
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (decoded.length != 25) {
            return false;
        }
        byte[] payload = Arrays.copyOf(decoded, 21);
        return MessageDigest.isEqual(checksum(payload), Arrays.copyOfRange(decoded, 21, 25));
    }

    static byte[] checksum(byte[] payload) {
        return Arrays.copyOf(Sha2.SHA_256.hash(Sha2.SHA_256.hash(payload)), 4);
    }

    /** Base58: the bytes as one big number written in base 58, plus a '1' for every leading zero byte. */
    static String base58(byte[] data) {
        StringBuilder digits = new StringBuilder();
        for (BigInteger n = new BigInteger(1, data); n.signum() > 0; ) {
            BigInteger[] quotientAndRemainder = n.divideAndRemainder(BASE);
            digits.append(ALPHABET.charAt(quotientAndRemainder[1].intValue()));
            n = quotientAndRemainder[0];
        }
        for (int i = 0; i < data.length && data[i] == 0; i++) {
            digits.append('1');
        }
        return digits.reverse().toString();
    }

    static byte[] decodeBase58(String text) {
        BigInteger n = BigInteger.ZERO;
        for (char c : text.toCharArray()) {
            int digit = ALPHABET.indexOf(c);
            if (digit < 0) {
                throw new IllegalArgumentException("not a Base58 character: " + c);
            }
            n = n.multiply(BASE).add(BigInteger.valueOf(digit));
        }
        byte[] magnitude = n.toByteArray();
        if (magnitude[0] == 0) { // BigInteger's sign byte, or the single byte of zero
            magnitude = Arrays.copyOfRange(magnitude, 1, magnitude.length);
        }
        int leadingZeros = 0;
        while (leadingZeros < text.length() && text.charAt(leadingZeros) == '1') {
            leadingZeros++;
        }
        return Bytes.concat(new byte[leadingZeros], magnitude);
    }
}
