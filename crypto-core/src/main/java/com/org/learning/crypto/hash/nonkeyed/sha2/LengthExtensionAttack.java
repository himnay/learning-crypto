package com.org.learning.crypto.hash.nonkeyed.sha2;

import com.org.learning.crypto.common.Bytes;

/**
 * The classic mistake: authenticating a message with {@code SHA-256(secret ‖ message)} instead of HMAC.
 *
 * <p>Given only the message, its tag and the secret's <i>length</i>, an attacker computes a valid tag for
 * {@code message ‖ glue ‖ extension}, where glue is the padding SHA-256 appended after the original input. The
 * secret itself is never needed. If the length is unknown, the attacker tries 1, 2, 3, ... until the server
 * accepts. Flickr's API signatures fell to exactly this in 2009 (with MD5).
 *
 * <p>Immune by design: HMAC (the outer hash hides the inner state), SHA-3 and BLAKE2/BLAKE3 (the digest is not
 * the whole internal state), and truncated variants such as SHA-512/256.
 */
public final class LengthExtensionAttack {

    /**
     * A forged message and the tag that verifies for it.
     *
     * @param message the original message, the glue padding, then the attacker's extension
     * @param tag     {@code SHA-256(secret ‖ message)}, computed without the secret
     */
    public record Forgery(byte[] message, byte[] tag) {
    }

    private LengthExtensionAttack() {
    }

    /**
     * @param knownMessage the message the attacker saw
     * @param knownTag     its tag, {@code SHA-256(secret ‖ knownMessage)}
     * @param secretLength the guessed length of the secret, in bytes
     * @param extension    what the attacker wants to append
     */
    public static Forgery forge(byte[] knownMessage, byte[] knownTag, int secretLength, byte[] extension) {
        long hashedSoFar = (long) secretLength + knownMessage.length;
        byte[] glue = Sha256FromScratch.padding(hashedSoFar);
        byte[] forgedMessage = Bytes.concat(knownMessage, glue, extension);
        byte[] forgedTag = Sha256FromScratch.continueFrom(knownTag, hashedSoFar + glue.length, extension);
        return new Forgery(forgedMessage, forgedTag);
    }
}
