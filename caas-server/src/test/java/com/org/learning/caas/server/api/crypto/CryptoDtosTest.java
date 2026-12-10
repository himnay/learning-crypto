package com.org.learning.caas.server.api.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import com.org.learning.caas.server.api.crypto.CryptoDtos.EncryptRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.PlaintextResponse;

/** Spring logs request and response bodies at DEBUG through their toString; plaintext must never reach a log. */
class CryptoDtosTest {

    @Test
    void recordsCarryingPlaintextNeverPrintIt() {
        String secret = "c2VjcmV0IHBheXJvbGwgZGF0YQ==";
        assertThat(new EncryptRequest("20261209171050847", secret, null).toString()).doesNotContain(secret);
        assertThat(new PlaintextResponse("20261209171050847", secret).toString()).doesNotContain(secret);
    }
}
