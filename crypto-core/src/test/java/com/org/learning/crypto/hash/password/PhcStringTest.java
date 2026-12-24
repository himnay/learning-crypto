package com.org.learning.crypto.hash.password;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PhcStringTest {

    private static final String ARGON2 =
            "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$QKHrg5tayLGcN+Y0HVPNaBqykOVLUxlMkZycXE1uWRM";

    @Test
    void parsesEveryField() {
        // when
        PhcString phc = PhcString.parse(ARGON2);

        // then
        assertThat(phc.id()).isEqualTo("argon2id");
        assertThat(phc.version()).isEqualTo(19);
        assertThat(phc.params()).containsExactly(
                java.util.Map.entry("m", "19456"), java.util.Map.entry("t", "2"), java.util.Map.entry("p", "1"));
        assertThat(phc.salt()).asString().isEqualTo("saltsaltsaltsalt");
        assertThat(phc.hash()).hasSize(32);
    }

    @Test
    void formatsBackToTheSameString() {
        assertThat(PhcString.parse(ARGON2)).hasToString(ARGON2);
    }

    @Test
    void versionIsOptional() {
        String scrypt = "$scrypt$ln=17,r=8,p=1$c2FsdA$aGFzaA";

        PhcString phc = PhcString.parse(scrypt);

        assertThat(phc.version()).isNull();
        assertThat(phc.intParam("ln")).isEqualTo(17);
        assertThat(phc).hasToString(scrypt);
    }

    @Test
    void rejectsStringsThatAreNotPhc() {
        assertThatThrownBy(() -> PhcString.parse("5f4dcc3b5aa765d61d8327deb882cf99"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PhcString.parse("$argon2id$v=19$m=19456$salt"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PhcString.parse(ARGON2).intParam("x"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("error messages end up in logs, so they never repeat the salt or the hash")
    void errorMessagesNeverContainTheSaltOrTheHash() {
        String hash = ARGON2.substring(ARGON2.lastIndexOf('$') + 1);
        String salt = "c2FsdHNhbHRzYWx0c2FsdA";

        assertThatThrownBy(() -> PhcString.parse(ARGON2.substring(1))).message().doesNotContain(hash);
        assertThatThrownBy(() -> PhcString.parse(ARGON2.replace("t=2", "t"))).message().doesNotContain(hash);
        assertThatThrownBy(() -> PhcString.parse("$argon2id$v=19$" + salt + "$" + hash)).message()
                .doesNotContain(salt).doesNotContain(hash);
        assertThatThrownBy(() -> PhcString.parse(ARGON2 + "$extra")).message().doesNotContain(hash);
        assertThatThrownBy(() -> PhcString.parse(ARGON2).intParam("x")).message().doesNotContain(hash);
    }
}
