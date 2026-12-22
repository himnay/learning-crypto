package com.org.learning.caas.server.service;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Service;

import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.domain.CaasJwe;
import com.org.learning.caas.server.domain.CaasJws;
import com.org.learning.caas.server.domain.Direction;
import com.org.learning.caas.server.domain.HashAlgorithm;
import com.org.learning.caas.server.domain.JoseCrypto;
import com.org.learning.caas.server.domain.JweHeader;
import com.org.learning.caas.server.domain.JwsHeader;
import com.org.learning.caas.server.domain.KeyLifecycle;
import com.org.learning.caas.server.domain.KeyRecord;
import com.org.learning.caas.server.domain.KeyStatus;
import com.org.learning.caas.server.domain.KeyUsage;
import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;
import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;

/**
 * Encrypt, decrypt, re-encrypt, sign, verify and data keys for a calling application, and hashing. Every keyed
 * operation applies the same rules in the same order: the key must exist and be the caller's (otherwise the one
 * {@code KEY_NOT_FOUND} answer), have the right usage, and have a status that allows the operation. Opening a token
 * then checks it against the key's own profile; a header never chooses the algorithm. Unwrapped key material is
 * zeroed after every use.
 */
@Service
public class CryptoService {

    private static final byte[] NO_AAD = new byte[0];

    private final KeyService keys;

    public CryptoService(KeyService keys) {
        this.keys = keys;
    }

    /** A decrypted payload and the alias of the key that opened it. */
    public record Opened(String alias, byte[] bytes) {

        @Override
        public String toString() {
            return "Opened[alias=" + alias + ", " + bytes.length + " bytes]";
        }
    }

    /** Which key checked a signature, and whether the signature matches. */
    public record Verified(String alias, boolean valid) {
    }

    /** A fresh data key: in plain for the caller to use, and as a {@code caas-dek} JWE for the caller to store. */
    public record DataKey(String alias, byte[] plaintextKey, CaasJwe encryptedKey) {

        @Override
        public String toString() {
            return "DataKey[alias=" + alias + ", plaintextKey=****, encryptedKey=" + encryptedKey.compact() + "]";
        }
    }

    public CaasJwe encrypt(Application caller, String alias, byte[] plaintext, byte[] aad) {
        return seal(usableKey(caller, alias, KeyUsage.ENCRYPT_DECRYPT, Direction.PROTECT), plaintext, aad);
    }

    public Opened decrypt(Application caller, String ciphertextToken, byte[] aad) {
        return openToken(caller, ciphertextToken, KeyUsage.ENCRYPT_DECRYPT, aad);
    }

    /** Decrypts as the source key, then encrypts under the target: the given alias, or else the source's newest. */
    public CaasJwe reencrypt(Application caller, String ciphertextToken, byte[] aad, String targetAlias) {
        return reseal(caller, ciphertextToken, KeyUsage.ENCRYPT_DECRYPT, aad, targetAlias);
    }

    /** The token's five parts, for inspection. Nothing in a token is secret, so no key and no lookup is needed. */
    public List<Object> decode(String token) {
        CaasJwe jwe = CaasJwe.parse(token);
        return List.of(jwe.header(), hex(jwe.encryptedKeyBytes()), hex(jwe.ivBytes()), hex(jwe.ciphertextBytes()),
                hex(jwe.tagBytes()));
    }

    /** A detached JWS over {@code message}, made with the key's own HMAC. */
    public CaasJws sign(Application caller, String alias, byte[] message) {
        KeyRecord key = usableKey(caller, alias, KeyUsage.SIGN_VERIFY, Direction.PROTECT);
        JwsHeader header = new JwsHeader(key.profile().joseAlg(), key.alias(), KeyUsage.SIGN_VERIFY.tokenType());
        byte[] material = keys.material(key);
        try {
            return JoseCrypto.sign(header, key.profile().mac(material), message);
        } finally {
            Arrays.fill(material, (byte) 0);
        }
    }

    /**
     * A signature that doesn't match is {@code valid: false}, not an error, and so is a header whose {@code alg} isn't
     * the key's: the MAC is only ever computed with the key's own algorithm. The comparison is constant-time.
     */
    public Verified verify(Application caller, byte[] message, String signatureToken) {
        CaasJws token = CaasJws.parse(signatureToken);
        JwsHeader header = token.header();
        KeyRecord key = usableKey(caller, header.kid(), KeyUsage.SIGN_VERIFY, Direction.UNPROTECT);
        if (!header.alg().equals(key.profile().joseAlg())) {
            return new Verified(key.alias(), false);
        }
        byte[] material = keys.material(key);
        try {
            return new Verified(key.alias(), JoseCrypto.verify(token, key.profile().mac(material), message));
        } finally {
            Arrays.fill(material, (byte) 0);
        }
    }

    /**
     * Checks the signature, then signs the same message under the target: the given alias, or else the newest key of
     * the signing key's rotation chain. A signature that doesn't match is {@code SIGNATURE_INVALID}: signing it anew
     * would turn a forgery into a valid signature.
     */
    public CaasJws resign(Application caller, byte[] message, String signatureToken, String targetAlias) {
        Verified source = verify(caller, message, signatureToken);
        if (!source.valid()) {
            throw new CaasException(ErrorCode.SIGNATURE_INVALID, "the signature does not match the message");
        }
        return sign(caller, targetOf(source.alias(), targetAlias), message);
    }

    /** A random data key of {@code keyBits} (128 or 256; missing means 256), encrypted under a wrapping key. */
    public DataKey generateDataKey(Application caller, String alias, Integer keyBits) {
        int bits = keyBits == null ? 256 : keyBits;
        if (bits != 128 && bits != 256) {
            throw new CaasException(ErrorCode.INVALID_REQUEST, "keyBits must be 128 or 256");
        }
        KeyRecord key = usableKey(caller, alias, KeyUsage.WRAP_UNWRAP, Direction.PROTECT);
        byte[] dataKey = Bytes.random(bits / 8);
        return new DataKey(key.alias(), dataKey, seal(key, dataKey, NO_AAD));
    }

    public Opened decryptDataKey(Application caller, String encryptedKeyToken) {
        return openToken(caller, encryptedKeyToken, KeyUsage.WRAP_UNWRAP, NO_AAD);
    }

    /** Moves an encrypted data key to the target: the given alias, or else the newest key of its rotation chain. */
    public CaasJwe rewrapDataKey(Application caller, String encryptedKeyToken, String targetAlias) {
        return reseal(caller, encryptedKeyToken, KeyUsage.WRAP_UNWRAP, NO_AAD, targetAlias);
    }

    /** Needs no key. An unknown algorithm is {@code INVALID_REQUEST}. */
    public byte[] hash(String algorithm, byte[] data) {
        return HashAlgorithm.fromName(algorithm).function().hash(data);
    }

    /**
     * Spec §5.4 steps 1-5 happen in {@link CaasJwe#parse}. This method checks step 6 ({@code typ} matches the
     * operation), then steps 7-9 (the key rules), and {@link #open} checks the rest.
     */
    private Opened openToken(Application caller, String text, KeyUsage usage, byte[] aad) {
        CaasJwe token = CaasJwe.parse(text);
        JweHeader header = token.header();
        if (!usage.tokenType().equals(header.typ())) {
            throw new CaasException(ErrorCode.INVALID_REQUEST,
                    "this operation takes a " + usage.tokenType() + " token, not " + header.typ());
        }
        KeyRecord key = usableKey(caller, header.kid(), usage, Direction.UNPROTECT);
        return new Opened(key.alias(), open(key, token, aad));
    }

    private CaasJwe reseal(Application caller, String text, KeyUsage usage, byte[] aad, String targetAlias) {
        Opened source = openToken(caller, text, usage, aad);
        try {
            return seal(usableKey(caller, targetOf(source.alias(), targetAlias), usage, Direction.PROTECT),
                    source.bytes(), aad);
        } finally {
            Arrays.fill(source.bytes(), (byte) 0);
        }
    }

    /** Where data moves to: the alias asked for, or else the newest key of the source's rotation chain. */
    private String targetOf(String sourceAlias, String targetAlias) {
        return targetAlias == null || targetAlias.isBlank() ? keys.chainHead(sourceAlias) : targetAlias;
    }

    /** The rule every keyed operation applies, in this order: ownership, usage, then status. */
    private KeyRecord usableKey(Application caller, String alias, KeyUsage usage, Direction direction) {
        if (alias == null || alias.isBlank()) {
            throw new CaasException(ErrorCode.INVALID_REQUEST, "keyAlias is required");
        }
        KeyRecord key = keys.get(alias);
        if (!key.applicationId().equals(caller.id())) {
            throw KeyService.keyNotFound(alias);
        }
        if (key.profile().usage() != usage) {
            throw new CaasException(ErrorCode.WRONG_KEY_USAGE,
                    "key " + alias + " is for " + key.profile().usage().label() + "; this needs " + usage.label());
        }
        KeyStatus status = KeyLifecycle.statusOf(key, keys.now());
        if (!KeyLifecycle.allows(status, direction)) {
            throw refusal(key, status);
        }
        return key;
    }

    /** A JWE under {@code key}, whose {@code typ} follows the key's usage: caas-ciphertext or caas-dek. */
    private CaasJwe seal(KeyRecord key, byte[] plaintext, byte[] aad) {
        JweHeader header = new JweHeader(key.profile().joseAlg(), JweHeader.ENCRYPTION, key.alias(),
                key.profile().usage().tokenType());
        byte[] material = keys.material(key);
        try {
            return JoseCrypto.encrypt(header, material, plaintext, aad);
        } finally {
            Arrays.fill(material, (byte) 0);
        }
    }

    /**
     * Spec §5.4 steps 10-12. A header that doesn't match the key's profile, a failed unwrap and a failed tag all look
     * the same.
     */
    private byte[] open(KeyRecord key, CaasJwe token, byte[] aad) {
        JweHeader header = token.header();
        if (!header.alg().equals(key.profile().joseAlg()) || !JweHeader.ENCRYPTION.equals(header.enc())) {
            throw decryptionFailed();
        }
        byte[] material = keys.material(key);
        try {
            return JoseCrypto.decrypt(token, material, aad);
        } catch (CryptoException e) {
            throw decryptionFailed();
        } finally {
            Arrays.fill(material, (byte) 0);
        }
    }

    private CaasException refusal(KeyRecord key, KeyStatus status) {
        return switch (status) {
            case GRACE -> {
                String replacement = keys.chainHead(key.alias());
                yield new CaasException(ErrorCode.KEY_ROTATED, "key " + key.alias() + " was rotated; use " + replacement,
                        Map.of("replacementAlias", replacement));
            }
            case EXPIRED -> new CaasException(ErrorCode.KEY_EXPIRED, "key " + key.alias() + " has expired");
            case DISABLED -> new CaasException(ErrorCode.KEY_DISABLED, "key " + key.alias() + " is disabled");
            case ACTIVE -> throw new IllegalStateException("an Active key allows every operation");
        };
    }

    private static CaasException decryptionFailed() {
        return new CaasException(ErrorCode.DECRYPTION_FAILED,
                "decryption failed: the key, the aad or the token does not match");
    }

    private static String hex(byte[] bytes) {
        return "hex:" + Bytes.hex(bytes);
    }
}
