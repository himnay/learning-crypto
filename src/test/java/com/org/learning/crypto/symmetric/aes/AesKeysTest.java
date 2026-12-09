package com.org.learning.crypto.symmetric.aes;

import com.org.learning.crypto.common.Bytes;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import javax.crypto.spec.SecretKeySpec;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AesKeysTest {

    @ParameterizedTest(name = "AES-{0}")
    @ValueSource(ints = {128, 192, 256})
    void generatesKeysOfEachLegalSize(int bits) {
        assertThat(AesKeys.generate(bits).getEncoded()).hasSize(bits / 8);
    }

    @Test
    void rejectsRsaSizedAndOtherIllegalKeys() {
        assertThatThrownBy(() -> AesKeys.generate(2048)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AesKeys.of(new byte[20])).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> AesKeys.requireAes(new SecretKeySpec(new byte[8], "DES")))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void passwordAndSaltAlwaysDeriveTheSameKey() {
        byte[] salt = Bytes.random(16);

        assertThat(AesKeys.fromPassword("pw".toCharArray(), salt, 1_000, 256).getEncoded())
                .hasSize(32)
                .isEqualTo(AesKeys.fromPassword("pw".toCharArray(), salt, 1_000, 256).getEncoded());
    }

    @Test
    void anotherSaltDerivesAnotherKey() {
        assertThat(AesKeys.fromPassword("pw".toCharArray(), Bytes.random(16), 1_000, 256).getEncoded())
                .isNotEqualTo(AesKeys.fromPassword("pw".toCharArray(), Bytes.random(16), 1_000, 256).getEncoded());
    }
}
