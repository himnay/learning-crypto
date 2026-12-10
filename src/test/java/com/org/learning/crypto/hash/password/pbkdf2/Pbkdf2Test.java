package com.org.learning.crypto.hash.password.pbkdf2;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class Pbkdf2Test {

    private final Pbkdf2 fast = new Pbkdf2(1_000); // a low count keeps the tests quick

    @Test
    @DisplayName("PBKDF2-HMAC-SHA256 test vectors from RFC 7914 §11")
    void matchesRfc7914() {
        assertThat(Bytes.hex(Pbkdf2.derive("passwd".toCharArray(), Bytes.utf8("salt"), 1, 64))).isEqualTo(
                "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
                        + "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783");
        assertThat(Bytes.hex(Pbkdf2.derive("Password".toCharArray(), Bytes.utf8("NaCl"), 80_000, 64))).isEqualTo(
                "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
                        + "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d");
    }

    @Test
    void verifiesTheRightPasswordOnly() {
        String stored = fast.hash("correct horse".toCharArray());

        assertThat(fast.verify("correct horse".toCharArray(), stored)).isTrue();
        assertThat(fast.verify("correct horse!".toCharArray(), stored)).isFalse();
    }

    @Test
    void samePasswordGetsADifferentHashEveryTime() {
        assertThat(fast.hash("hunter2".toCharArray())).isNotEqualTo(fast.hash("hunter2".toCharArray()));
    }

    @Test
    void defaultUsesTheOwaspIterationCount() {
        String stored = new Pbkdf2().hash("pw".toCharArray());

        assertThat(stored).startsWith("$pbkdf2-sha256$i=600000$");
    }

    @Test
    void weakerStoredHashesNeedARehash() {
        String old = new Pbkdf2(1_000).hash("pw".toCharArray());

        assertThat(new Pbkdf2(2_000).needsRehash(old)).isTrue();
        assertThat(new Pbkdf2(1_000).needsRehash(old)).isFalse();
        assertThat(new Pbkdf2(2_000).verify("pw".toCharArray(), old)).isTrue(); // still verifies meanwhile
    }
}
