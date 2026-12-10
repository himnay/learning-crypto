package com.org.learning.caas.server.domain;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.function.Consumer;

import org.junit.jupiter.api.Test;

import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;

class CaasJweTest {

    static final String KID = "20261209171050847";
    static final JweHeader HEADER = new JweHeader("A256KW", "A256GCM", KID, "caas-ciphertext");
    /** The canonical encoding of {@link #HEADER}, computed independently with Python. */
    static final String H =
            "eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiMjAyNjEyMDkxNzEwNTA4NDciLCJ0eXAiOiJjYWFzLWNpcGhlcnRleHQifQ";

    static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String json(String header) {
        return b64(header.getBytes(US_ASCII));
    }

    static String token(String header, int keyBytes, int ivBytes, int ciphertextBytes, int tagBytes) {
        return String.join(".", header, b64(new byte[keyBytes]), b64(new byte[ivBytes]),
                b64(new byte[ciphertextBytes]), b64(new byte[tagBytes]));
    }

    static void assertInvalidRequest(List<String> texts, Consumer<String> parse) {
        for (String text : texts) {
            assertThatThrownBy(() -> parse.accept(text)).as(String.valueOf(text))
                    .isInstanceOfSatisfying(CaasException.class,
                            e -> assertThat(e.code()).isEqualTo(ErrorCode.INVALID_REQUEST));
        }
    }

    static void assertDetail(String text, String detail) {
        assertThatThrownBy(() -> CaasJwe.parse(text)).as(text)
                .isInstanceOfSatisfying(CaasException.class, e -> {
                    assertThat(e.code()).isEqualTo(ErrorCode.INVALID_REQUEST);
                    assertThat(e.getMessage()).isEqualTo(detail);
                });
    }

    /** Spec §5.4 puts step 3 before step 4: a bad character in any segment is reported before a wrong size. */
    @Test
    void checksEverySegmentIsBase64UrlBeforeAnySize() {
        assertDetail(String.join(".", H, b64(new byte[39]), b64(new byte[12]), "AAA!", b64(new byte[16])),
                "the ciphertext is not unpadded base64url");
    }

    /** Spec §5.4 puts step 4 before step 5: the segment sizes are checked before the header is read. */
    @Test
    void checksSegmentSizesBeforeTheHeader() {
        String zip = json("{\"alg\":\"A256KW\",\"enc\":\"A256GCM\",\"kid\":\"" + KID
                + "\",\"typ\":\"caas-ciphertext\",\"zip\":\"DEF\"}");
        assertDetail(token(zip, 40, 11, 5, 16), "the IV must be 12 bytes");
    }

    @Test
    void headerIsCanonicalJsonInUnpaddedBase64Url() {
        assertThat(HEADER.encode()).isEqualTo(H);
        assertThat(JweHeader.decode(H)).isEqualTo(HEADER);
        assertThat(new JweHeader("A128KW", "A256GCM", KID, "caas-dek").encode()).isEqualTo(
                json("{\"alg\":\"A128KW\",\"enc\":\"A256GCM\",\"kid\":\"" + KID + "\",\"typ\":\"caas-dek\"}"));
        assertThatThrownBy(() -> new JweHeader("dir", "A256GCM", KID, "caas-ciphertext"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void parseSplitsFiveSegmentsAndTrims() {
        String text = token(H, 40, 12, 5, 16);
        CaasJwe jwe = CaasJwe.parse("  " + text + "\n");
        assertThat(jwe.compact()).isEqualTo(text);
        assertThat(jwe.header()).isEqualTo(HEADER);
        assertThat(jwe.encryptedKeyBytes()).hasSize(40);
        assertThat(jwe.ivBytes()).hasSize(12);
        assertThat(jwe.ciphertextBytes()).hasSize(5);
        assertThat(jwe.tagBytes()).hasSize(16);
        assertThat(CaasJwe.parse(token(H, 40, 12, 0, 16)).ciphertextBytes()).isEmpty();
    }

    @Test
    void rejectsMalformedTokens() {
        String ek = b64(new byte[40]);
        String iv = b64(new byte[12]);
        String ct = b64(new byte[5]);
        String tag = b64(new byte[16]);
        List<String> bad = new ArrayList<>(Arrays.asList(
                null,
                "",
                String.join(".", H, ek, iv, tag),
                String.join(".", H, ek, iv, ct, tag, tag),
                String.join(".", H, ek, iv, ct + "=", tag),
                String.join(".", H, ek, "AAAAAAAA AAAAAAA", ct, tag),
                String.join(".", H, ek, iv, ct, tag.substring(0, 21) + "B"),
                token(H, 32, 12, 5, 16),
                token(H, 40, 11, 5, 16),
                token(H, 40, 12, 5, 15),
                token(H, 40, 12, 1_050_000, 16)));
        String kid = "\"kid\":\"" + KID + "\"";
        for (String header : List.of(
                "{\"alg\":\"A256KW\",\"enc\":\"A256GCM\"," + kid + ",\"typ\":\"caas-ciphertext\",\"x\":\"1\"}",
                "{\"alg\":\"A256KW\",\"enc\":\"A256GCM\"," + kid + ",\"typ\":\"caas-ciphertext\",\"zip\":\"DEF\"}",
                "{\"enc\":\"A256GCM\",\"alg\":\"A256KW\"," + kid + ",\"typ\":\"caas-ciphertext\"}",
                "{\"alg\":\"A256KW\",\"alg\":\"A256KW\",\"enc\":\"A256GCM\"," + kid + ",\"typ\":\"caas-ciphertext\"}",
                "{\"alg\":\"dir\",\"enc\":\"A256GCM\"," + kid + ",\"typ\":\"caas-ciphertext\"}",
                "{\"alg\":\"A256KW\",\"enc\":\"A128GCM\"," + kid + ",\"typ\":\"caas-ciphertext\"}",
                "{\"alg\":\"A256KW\",\"enc\":\"A256GCM\"," + kid + ",\"typ\":\"JWT\"}",
                "{\"alg\":\"A256KW\",\"enc\":\"A256GCM\",\"kid\":\"2026120917105084\",\"typ\":\"caas-ciphertext\"}",
                "{\"alg\": \"A256KW\",\"enc\":\"A256GCM\"," + kid + ",\"typ\":\"caas-ciphertext\"}")) {
            bad.add(String.join(".", json(header), ek, iv, ct, tag));
        }
        assertInvalidRequest(bad, CaasJwe::parse);
    }
}
