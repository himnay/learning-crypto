package com.org.learning.caas.server.domain;

import static com.org.learning.caas.server.domain.KeyProfile.AES256_KW;
import static com.org.learning.caas.server.domain.KeyProfile.HMAC_SHA384;
import static com.org.learning.caas.server.domain.KeyProfile.HMAC_SHA512;
import static com.org.learning.caas.server.domain.KeyProfile.JWE_A256KW;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;

import org.junit.jupiter.api.Test;

import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;
import com.org.learning.crypto.common.Bytes;

class KeyProfileTest {

    @Test
    void codesFormatsUsagesAndJoseAlgorithms() {
        assertThat(KeyProfile.fromCode("JWE-A256KW")).isEqualTo(JWE_A256KW);
        assertThat(JWE_A256KW.format()).isEqualTo("AES 256");
        assertThat(HMAC_SHA384.format()).isEqualTo("HMAC 384");
        assertThat(AES256_KW.usage()).isEqualTo(KeyUsage.WRAP_UNWRAP);
        assertThat(KeyUsage.WRAP_UNWRAP.label()).isEqualTo("Wrap key, Unwrap key");
        assertThat(KeyUsage.ENCRYPT_DECRYPT.operations()).containsExactly("ENCRYPT", "DECRYPT");
        assertThat(Arrays.stream(KeyProfile.values()).map(KeyProfile::joseAlg))
                .containsExactly("A128KW", "A256KW", "HS256", "HS384", "HS512", "A256KW");
        assertThat(Arrays.stream(KeyUsage.values()).map(KeyUsage::tokenType))
                .containsExactly("caas-ciphertext", "caas-sig", "caas-dek");
    }

    @Test
    void materialLengths() {
        assertThat(Arrays.stream(KeyProfile.values()).map(KeyProfile::materialLength))
                .containsExactly(16, 32, 32, 48, 64, 32);
    }

    @Test
    void unknownNamesAreInvalidRequests() {
        for (String code : Arrays.asList("AES-ECB", "CHACHA20-POLY1305", "AES256-GCM", null)) {
            assertThatThrownBy(() -> KeyProfile.fromCode(code)).isInstanceOfSatisfying(CaasException.class,
                    e -> assertThat(e.code()).isEqualTo(ErrorCode.INVALID_REQUEST));
        }
        for (String name : Arrays.asList("QA", null)) {
            assertThatThrownBy(() -> Environment.fromName(name)).isInstanceOfSatisfying(CaasException.class,
                    e -> assertThat(e.code()).isEqualTo(ErrorCode.INVALID_REQUEST));
        }
    }

    @Test
    void macProfilesUseTheMatchingHmac() {
        assertThat(HMAC_SHA512.mac(Bytes.random(64)).algorithm()).isEqualTo("HmacSHA512");
        assertThatThrownBy(() -> JWE_A256KW.mac(new byte[32])).isInstanceOf(IllegalStateException.class);
    }
}
