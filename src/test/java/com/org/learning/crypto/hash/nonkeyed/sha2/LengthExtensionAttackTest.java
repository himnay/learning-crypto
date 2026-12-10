package com.org.learning.crypto.hash.nonkeyed.sha2;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.sha2.LengthExtensionAttack.Forgery;
import com.org.learning.crypto.hash.keyed.hmac.Hmac;
import org.junit.jupiter.api.Test;

import java.security.MessageDigest;

import static com.org.learning.crypto.common.Bytes.utf8;
import static org.assertj.core.api.Assertions.assertThat;

class LengthExtensionAttackTest {

    /** Known only to the server. */
    private final byte[] secret = utf8("s3rv3r-0nly-s3cr3t");

    /** The mistake under attack: a "MAC" built as SHA-256(secret ‖ message). */
    private boolean naiveServerAccepts(byte[] message, byte[] tag) {
        return MessageDigest.isEqual(Sha2.SHA_256.hash(Bytes.concat(secret, message)), tag);
    }

    @Test
    void forgesATagTheNaiveServerAcceptsWithoutKnowingTheSecret() {
        // given: the attacker captures a signed request
        byte[] message = utf8("user=alice&role=user");
        byte[] tag = Sha2.SHA_256.hash(Bytes.concat(secret, message));

        // when: the attacker appends a parameter, knowing only how long the secret is
        Forgery forgery = LengthExtensionAttack.forge(message, tag, secret.length, utf8("&role=admin"));

        // then
        assertThat(naiveServerAccepts(forgery.message(), forgery.tag())).isTrue();
        assertThat(Bytes.utf8String(forgery.message())).startsWith("user=alice&role=user").endsWith("&role=admin");
    }

    @Test
    void anUnknownSecretLengthIsFoundByTryingEveryLength() {
        // given
        byte[] message = utf8("amount=10");
        byte[] tag = Sha2.SHA_256.hash(Bytes.concat(secret, message));

        // when
        int acceptedLength = -1;
        for (int guess = 1; guess <= 64 && acceptedLength < 0; guess++) {
            Forgery forgery = LengthExtensionAttack.forge(message, tag, guess, utf8("0000"));
            if (naiveServerAccepts(forgery.message(), forgery.tag())) {
                acceptedLength = guess;
            }
        }

        // then
        assertThat(acceptedLength).isEqualTo(secret.length);
    }

    @Test
    void theSameTrickFailsAgainstHmac() {
        // given
        Hmac hmac = new Hmac(Hmac.Algorithm.HMAC_SHA256, secret);
        byte[] message = utf8("user=alice&role=user");
        byte[] tag = hmac.tag(message);

        // when / then: no guessed length produces an accepted tag
        for (int guess = 1; guess <= 64; guess++) {
            Forgery forgery = LengthExtensionAttack.forge(message, tag, guess, utf8("&role=admin"));
            assertThat(hmac.verify(forgery.message(), forgery.tag())).isFalse();
        }
    }
}
