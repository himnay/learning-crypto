package com.org.learning.crypto.hash.password.argon2;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class Argon2idTest {

    private final Argon2id fast = new Argon2id(1_024, 1, 1); // 1 MiB, 1 pass: quick tests

    @Test
    @DisplayName("Argon2id test vector from RFC 9106 §5.3 (with secret and associated data)")
    void matchesRfc9106() {
        byte[] tag = Argon2id.derive(filled(32, 0x01), filled(16, 0x02), 32, 3, 4, 32,
                filled(8, 0x03), filled(12, 0x04));

        assertThat(Bytes.hex(tag)).isEqualTo("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
    }

    @Test
    @DisplayName("verifies a PHC string made by another implementation (Python cryptography / OpenSSL)")
    void verifiesAHashFromAnotherImplementation() {
        String fromPython = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$QKHrg5tayLGcN+Y0HVPNaBqykOVLUxlMkZycXE1uWRM";

        assertThat(fast.verify("correct horse battery staple".toCharArray(), fromPython)).isTrue();
        assertThat(fast.verify("correct horse battery stapler".toCharArray(), fromPython)).isFalse();
    }

    @Test
    void defaultsAreTheOwaspMinimum() {
        String stored = new Argon2id().hash("pw".toCharArray());

        assertThat(stored).startsWith("$argon2id$v=19$m=19456,t=2,p=1$");
        assertThat(new Argon2id().verify("pw".toCharArray(), stored)).isTrue();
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
    void cheaperStoredHashesNeedARehash() {
        String old = fast.hash("pw".toCharArray());

        assertThat(new Argon2id(2_048, 1, 1).needsRehash(old)).isTrue();
        assertThat(new Argon2id(1_024, 2, 1).needsRehash(old)).isTrue();
        assertThat(fast.needsRehash(old)).isFalse();
    }

    @Test
    void rejectsLessThan8KibPerLane() {
        assertThatThrownBy(() -> new Argon2id(16, 1, 4)).isInstanceOf(IllegalArgumentException.class);
    }

    private static byte[] filled(int length, int value) {
        byte[] bytes = new byte[length];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }
}
