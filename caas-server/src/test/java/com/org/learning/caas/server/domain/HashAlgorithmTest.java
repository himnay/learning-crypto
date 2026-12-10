package com.org.learning.caas.server.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.org.learning.caas.server.error.CaasException;
import com.org.learning.crypto.common.Bytes;

class HashAlgorithmTest {

    @Test
    void offersExactlyTheSpecList() {
        assertThat(Arrays.stream(HashAlgorithm.values()).map(HashAlgorithm::displayName)).containsExactly(
                "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-512", "BLAKE2b-512", "BLAKE3-256");
    }

    @Test
    void sha256OfAbc() {
        assertThat(Bytes.hex(HashAlgorithm.fromName("sha-256").function().hash(Bytes.utf8("abc"))))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void legacyNamesAreRejected() {
        for (String n : List.of("MD5", "SHA-1", "")) {
            assertThatThrownBy(() -> HashAlgorithm.fromName(n)).isInstanceOf(CaasException.class);
        }
    }
}
