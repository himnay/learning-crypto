package com.org.learning.caas.server.domain;

import static com.org.learning.caas.server.domain.CaasJweTest.assertInvalidRequest;
import static com.org.learning.caas.server.domain.CaasJweTest.b64;
import static com.org.learning.caas.server.domain.CaasJweTest.json;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;

import org.junit.jupiter.api.Test;

import com.org.learning.crypto.common.Bytes;

class CaasJwsTest {

    static final String KID = "20261209171050847";
    static final JwsHeader HEADER = new JwsHeader("HS256", KID, "caas-sig");
    /** The canonical encoding of {@link #HEADER}, computed independently with Python. */
    static final String H = "eyJhbGciOiJIUzI1NiIsImtpZCI6IjIwMjYxMjA5MTcxMDUwODQ3IiwidHlwIjoiY2Fhcy1zaWcifQ";

    @Test
    void headerIsCanonicalJsonInUnpaddedBase64Url() {
        assertThat(HEADER.encode()).isEqualTo(H);
        assertThat(JwsHeader.decode(H)).isEqualTo(HEADER);
        assertThatThrownBy(() -> new JwsHeader("none", KID, "caas-sig")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void compactIsHeaderDotDotSignature() {
        String signature = b64(new byte[32]);
        CaasJws jws = CaasJws.parse(" " + H + ".." + signature + "\n");
        assertThat(jws.compact()).isEqualTo(H + ".." + signature);
        assertThat(jws.header()).isEqualTo(HEADER);
        assertThat(jws.signatureBytes()).hasSize(32);
    }

    @Test
    void rejectsMalformedSignatures() {
        String sig = b64(new byte[32]);
        String kid = "\"kid\":\"" + KID + "\"";
        assertInvalidRequest(Arrays.asList(
                null,
                "",
                H + "." + b64(Bytes.utf8("attached")) + "." + sig,
                H + "." + sig,
                H + ".." + sig + "." + sig,
                H + "..",
                json("{\"alg\":\"none\"," + kid + ",\"typ\":\"caas-sig\"}") + ".." + sig,
                json("{\"alg\":\"HS256\"," + kid + ",\"typ\":\"JWT\"}") + ".." + sig), CaasJws::parse);
    }
}
