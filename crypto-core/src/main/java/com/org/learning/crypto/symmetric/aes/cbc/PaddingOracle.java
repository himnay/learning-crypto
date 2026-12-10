package com.org.learning.crypto.symmetric.aes.cbc;

import com.org.learning.crypto.symmetric.aes.AesKeys;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;

/**
 * A vulnerable server. It decrypts AES-CBC messages and, by accident, tells the caller whether the padding was
 * valid: a distinct error message, a different HTTP status, or just a different response time. That single
 * bit is enough to decrypt anything ({@link PaddingOracleAttack}).
 *
 * <p>Real cases: ASP.NET (2010, MS10-070), the Lucky Thirteen timing attack on TLS CBC suites (2013) and POODLE
 * against SSL 3.0 (2014).
 */
public final class PaddingOracle {

    private final SecretKey key;
    private final AtomicLong queries = new AtomicLong();

    public PaddingOracle(SecretKey key) {
        this.key = AesKeys.requireAes(key);
    }

    /** Decrypts {@code IV ‖ ciphertext} and reports only whether the padding was valid. */
    public boolean isPaddingValid(byte[] message) {
        queries.incrementAndGet();
        try {
            Cipher cipher = Cipher.getInstance(AesCbc.TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(Arrays.copyOfRange(message, 0, 16)));
            cipher.doFinal(Arrays.copyOfRange(message, 16, message.length));
            return true;
        } catch (BadPaddingException e) {
            return false;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** How many times the oracle has been asked. */
    public long queries() {
        return queries.get();
    }
}
