package com.org.learning.caas.server.domain;

import static java.nio.charset.StandardCharsets.US_ASCII;

import java.util.Arrays;
import java.util.Map;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;
import com.org.learning.crypto.hash.keyed.MacFunction;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import com.org.learning.crypto.symmetric.aes.gcm.AesGcm;
import com.org.learning.crypto.symmetric.aes.kw.AesKeyWrap;

/**
 * JWE and JWS made from crypto-core primitives only.
 * <ul>
 * <li>JWE: a fresh 256-bit content-encryption key (CEK) encrypts the data with AES-256-GCM ({@code enc} A256GCM),
 * and the CaaS key wraps the CEK with AES Key Wrap ({@code alg} A128KW or A256KW). Each CEK encrypts one message,
 * and Key Wrap needs no nonce, so a long-lived key never meets GCM's limit on random nonces. The associated data
 * starts with the encoded header, so changing any header member makes the tag fail.</li>
 * <li>JWS: an HMAC over {@code header || '.' || BASE64URL(message)}, with the payload left out of the token.</li>
 * </ul>
 * The algorithm always comes from the key, never from the header: a header naming another algorithm fails.
 */
public final class JoseCrypto {

    private static final int CEK_BYTES = 32;
    private static final Map<String, Integer> KEK_BYTES = Map.of("A128KW", 16, "A256KW", 32);
    private static final Map<String, String> MAC_ALGORITHMS =
            Map.of("HS256", "HmacSHA256", "HS384", "HmacSHA384", "HS512", "HmacSHA512");

    private JoseCrypto() {
    }

    public static CaasJwe encrypt(JweHeader header, byte[] kek, byte[] plaintext, byte[] callerAad) {
        if (kek.length != KEK_BYTES.get(header.alg())) {
            throw new IllegalArgumentException(header.alg() + " needs a " + KEK_BYTES.get(header.alg()) + "-byte key");
        }
        String encodedHeader = header.encode();
        byte[] cek = Bytes.random(CEK_BYTES);
        try {
            byte[] encryptedKey = AesKeyWrap.wrap(kek, cek);
            byte[] sealed = new AesGcm(AesKeys.of(cek)).encrypt(plaintext, associatedData(encodedHeader, callerAad));
            int tagStart = sealed.length - CaasJwe.TAG_BYTES;
            return new CaasJwe(encodedHeader, Base64Url.encode(encryptedKey),
                    Base64Url.encode(Arrays.copyOfRange(sealed, 0, CaasJwe.IV_BYTES)),
                    Base64Url.encode(Arrays.copyOfRange(sealed, CaasJwe.IV_BYTES, tagStart)),
                    Base64Url.encode(Arrays.copyOfRange(sealed, tagStart, sealed.length)));
        } finally {
            Arrays.fill(cek, (byte) 0);
        }
    }

    /** Throws crypto-core's {@link CryptoException} for a wrong key, a wrong AAD or any changed segment. */
    public static byte[] decrypt(CaasJwe token, byte[] kek, byte[] callerAad) {
        if (kek.length != KEK_BYTES.get(token.header().alg())) {
            throw new CryptoException("the key does not fit the token's alg");
        }
        byte[] cek = AesKeyWrap.unwrap(kek, token.encryptedKeyBytes());
        try {
            byte[] sealed = Bytes.concat(token.ivBytes(), token.ciphertextBytes(), token.tagBytes());
            return new AesGcm(AesKeys.of(cek)).decrypt(sealed, associatedData(token.protectedHeader(), callerAad));
        } finally {
            Arrays.fill(cek, (byte) 0);
        }
    }

    public static CaasJws sign(JwsHeader header, MacFunction mac, byte[] message) {
        if (!fits(header, mac)) {
            throw new IllegalArgumentException(header.alg() + " does not match the key's " + mac.algorithm());
        }
        String encodedHeader = header.encode();
        return new CaasJws(encodedHeader, Base64Url.encode(mac.tag(signingInput(encodedHeader, message))));
    }

    /** False for another message, another key, or a header whose {@code alg} is not the key's. */
    public static boolean verify(CaasJws token, MacFunction mac, byte[] message) {
        return fits(token.header(), mac)
                && mac.verify(signingInput(token.protectedHeader(), message), token.signatureBytes());
    }

    /**
     * RFC 7516 §5.1: ASCII(header), or ASCII(header || '.' || BASE64URL(callerAad)) when the caller gives
     * associated data. An empty AAD counts as none.
     */
    public static byte[] associatedData(String encodedHeader, byte[] callerAad) {
        String aad = callerAad == null || callerAad.length == 0
                ? encodedHeader
                : encodedHeader + "." + Base64Url.encode(callerAad);
        return aad.getBytes(US_ASCII);
    }

    private static byte[] signingInput(String encodedHeader, byte[] message) {
        return (encodedHeader + "." + Base64Url.encode(message)).getBytes(US_ASCII);
    }

    private static boolean fits(JwsHeader header, MacFunction mac) {
        return MAC_ALGORITHMS.get(header.alg()).equals(mac.algorithm());
    }
}
