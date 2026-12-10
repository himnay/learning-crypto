package com.org.learning.crypto.hash.keyed.hmac;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static com.org.learning.crypto.common.Bytes.utf8;
import static org.assertj.core.api.Assertions.assertThat;

class WebhookSignatureTest {

    private static final byte[] SECRET = utf8("It's a Secret to Everybody");
    private static final byte[] BODY = utf8("Hello, World!");
    private static final String EXPECTED =
            "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

    @Test
    @DisplayName("matches the worked example in GitHub's 'Validating webhook deliveries' guide")
    void matchesGitHubsWorkedExample() {
        assertThat(WebhookSignature.sign(SECRET, BODY)).isEqualTo(EXPECTED);
        assertThat(WebhookSignature.verify(SECRET, BODY, EXPECTED)).isTrue();
    }

    @Test
    void rejectsAChangedBody() {
        assertThat(WebhookSignature.verify(SECRET, utf8("Hello, World?"), EXPECTED)).isFalse();
    }

    @Test
    void rejectsTheWrongSecret() {
        assertThat(WebhookSignature.verify(utf8("guessed secret"), BODY, EXPECTED)).isFalse();
    }

    @Test
    void rejectsMissingOrMalformedHeaders() {
        assertThat(WebhookSignature.verify(SECRET, BODY, null)).isFalse();
        assertThat(WebhookSignature.verify(SECRET, BODY, EXPECTED.substring("sha256=".length()))).isFalse();
        assertThat(WebhookSignature.verify(SECRET, BODY, "sha256=not-hex")).isFalse();
        assertThat(WebhookSignature.verify(SECRET, BODY, "sha256=")).isFalse();
    }
}
