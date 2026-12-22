package com.org.learning.caas.server.api.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

import com.org.learning.caas.server.api.crypto.CryptoDtos.DataKeyPlaintextResponse;
import com.org.learning.caas.server.api.crypto.CryptoDtos.DataKeyResponse;
import com.org.learning.caas.server.api.crypto.CryptoDtos.EncryptRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.HashRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.PlaintextResponse;
import com.org.learning.caas.server.api.crypto.CryptoDtos.ResignRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.SignRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.VerifyRequest;

/**
 * Spring logs request and response bodies through their toString (cut short at DEBUG, whole at TRACE). Plaintext,
 * messages, hash input and data keys must never reach a log.
 */
class CryptoDtosTest {

    @Test
    void recordsCarryingPlaintextNeverPrintIt() {
        String secret = "c2VjcmV0IHBheXJvbGwgZGF0YQ==";
        String alias = "20261209171050847";
        for (Object body : List.of(
                new EncryptRequest(alias, secret, null),
                new PlaintextResponse(alias, secret),
                new SignRequest(alias, secret),
                new VerifyRequest(secret, "eyJ..c2ln"),
                new ResignRequest(secret, "eyJ..c2ln", alias),
                new HashRequest("SHA-256", secret),
                new DataKeyResponse(alias, secret, "eyJ.a.b.c.d"),
                new DataKeyPlaintextResponse(alias, secret))) {
            assertThat(body.toString()).as(body.getClass().getSimpleName()).doesNotContain(secret);
        }
    }
}
