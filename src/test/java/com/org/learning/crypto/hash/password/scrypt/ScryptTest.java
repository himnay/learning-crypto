package com.org.learning.crypto.hash.password.scrypt;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ScryptTest {

    private final Scrypt fast = new Scrypt(10, 8, 1); // N = 1024: 1 MiB instead of 128 MiB

    @Test
    @DisplayName("scrypt test vectors from RFC 7914 §12")
    void matchesRfc7914() {
        assertThat(Bytes.hex(Scrypt.derive(new byte[0], new byte[0], 16, 1, 1, 64))).isEqualTo(
                "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
                        + "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906");
        assertThat(Bytes.hex(Scrypt.derive(Bytes.utf8("password"), Bytes.utf8("NaCl"), 1024, 8, 16, 64))).isEqualTo(
                "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
                        + "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640");
    }

    @Test
    void verifiesTheRightPasswordOnly() {
        String stored = fast.hash("correct horse".toCharArray());

        assertThat(stored).startsWith("$scrypt$ln=10,r=8,p=1$");
        assertThat(fast.verify("correct horse".toCharArray(), stored)).isTrue();
        assertThat(fast.verify("correct horse!".toCharArray(), stored)).isFalse();
    }

    @Test
    void samePasswordGetsADifferentHashEveryTime() {
        assertThat(fast.hash("hunter2".toCharArray())).isNotEqualTo(fast.hash("hunter2".toCharArray()));
    }

    @Test
    void lessMemoryHardHashesNeedARehash() {
        String old = fast.hash("pw".toCharArray());

        assertThat(new Scrypt(11, 8, 1).needsRehash(old)).isTrue();
        assertThat(fast.needsRehash(old)).isFalse();
    }
}
