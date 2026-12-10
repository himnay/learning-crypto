package com.org.learning.caas.server.service;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.springframework.stereotype.Service;

import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.domain.CaasJwe;
import com.org.learning.caas.server.domain.Direction;
import com.org.learning.caas.server.domain.JoseCrypto;
import com.org.learning.caas.server.domain.JweHeader;
import com.org.learning.caas.server.domain.KeyLifecycle;
import com.org.learning.caas.server.domain.KeyRecord;
import com.org.learning.caas.server.domain.KeyStatus;
import com.org.learning.caas.server.domain.KeyUsage;
import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;
import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;

/**
 * Encrypt, decrypt and re-encrypt for a calling application. Every operation applies the same rules in the same
 * order: the key must exist and be the caller's (otherwise the one {@code KEY_NOT_FOUND} answer), have the right
 * usage, and have a status that allows the operation. Decryption then checks the token against the key's own
 * profile; the header never chooses the algorithm. The unwrapped key material is zeroed after every use.
 */
@Service
public class CryptoService {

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

    public CaasJwe encrypt(Application caller, String alias, byte[] plaintext, byte[] aad) {
        return seal(usableKey(caller, alias, KeyUsage.ENCRYPT_DECRYPT, Direction.PROTECT), plaintext, aad);
    }

    /** Spec §5.4 steps 1-5 happen in {@link CaasJwe#parse}; the rest follow here in order. */
    public Opened decrypt(Application caller, String ciphertextToken, byte[] aad) {
        CaasJwe token = CaasJwe.parse(ciphertextToken);
        JweHeader header = token.header();
        if (!KeyUsage.ENCRYPT_DECRYPT.tokenType().equals(header.typ())) {
            throw new CaasException(ErrorCode.INVALID_REQUEST, "the token is not a ciphertext: its typ is " + header.typ());
        }
        KeyRecord key = usableKey(caller, header.kid(), KeyUsage.ENCRYPT_DECRYPT, Direction.UNPROTECT);
        return new Opened(key.alias(), open(key, token, aad));
    }

    /** Decrypts as the source key, then encrypts under the target: the given alias, or else the source's newest. */
    public CaasJwe reencrypt(Application caller, String ciphertextToken, byte[] aad, String targetAlias) {
        Opened source = decrypt(caller, ciphertextToken, aad);
        try {
            String target = targetAlias == null || targetAlias.isBlank() ? keys.chainHead(source.alias()) : targetAlias;
            return seal(usableKey(caller, target, KeyUsage.ENCRYPT_DECRYPT, Direction.PROTECT), source.bytes(), aad);
        } finally {
            Arrays.fill(source.bytes(), (byte) 0);
        }
    }

    /** The token's five parts, for inspection. Nothing in a token is secret, so no key and no lookup is needed. */
    public List<Object> decode(String token) {
        CaasJwe jwe = CaasJwe.parse(token);
        return List.of(jwe.header(), hex(jwe.encryptedKeyBytes()), hex(jwe.ivBytes()), hex(jwe.ciphertextBytes()),
                hex(jwe.tagBytes()));
    }

    /** The rule every operation applies, in this order: ownership, usage, then status. */
    KeyRecord usableKey(Application caller, String alias, KeyUsage usage, Direction direction) {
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

    /** A JWE under {@code key}, whose {@code typ} follows the key's usage. */
    CaasJwe seal(KeyRecord key, byte[] plaintext, byte[] aad) {
        JweHeader header = new JweHeader(key.profile().joseAlg(), JweHeader.ENCRYPTION, key.alias(),
                key.profile().usage().tokenType());
        byte[] material = keys.material(key);
        try {
            return JoseCrypto.encrypt(header, material, plaintext, aad);
        } finally {
            Arrays.fill(material, (byte) 0);
        }
    }

    /** Refuses a header that doesn't match the key's profile; a failed unwrap and a failed tag look the same. */
    byte[] open(KeyRecord key, CaasJwe token, byte[] aad) {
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
