package com.org.learning.crypto.hash.password.bcrypt;

import com.org.learning.crypto.common.Bytes;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BcryptTest {

    private final Bcrypt fast = new Bcrypt(4); // the minimum cost keeps the tests quick

    @Test
    @DisplayName("verifies the OpenBSD/Openwall test vector")
    void verifiesKnownVector() {
        assertThat(fast.verify("U*U".toCharArray(), "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"))
                .isTrue();
    }

    @Test
    @DisplayName("verifies a hash made by Python's bcrypt library")
    void verifiesAHashFromAnotherImplementation() {
        String fromPython = "$2b$10$abcdefghijklmnopqrstuuGGgFFcYeueaAql8Z7U7CnCTRw4DR77W";

        assertThat(fast.verify("correct horse battery staple".toCharArray(), fromPython)).isTrue();
        assertThat(fast.verify("correct horse battery stapler".toCharArray(), fromPython)).isFalse();
    }

    @Test
    void storesVersionCostSaltAndHashInOneString() {
        String stored = new Bcrypt(5).hash("pw".toCharArray());

        assertThat(stored).startsWith("$2b$05$").hasSize(60); // 7 + 22 salt + 31 hash characters
    }

    @Test
    void verifiesTheRightPasswordOnly() {
        String stored = fast.hash("Tr0ub4dor&3".toCharArray());

        assertThat(fast.verify("Tr0ub4dor&3".toCharArray(), stored)).isTrue();
        assertThat(fast.verify("Tr0ub4dor&4".toCharArray(), stored)).isFalse();
    }

    @Test
    @DisplayName("gotcha: plain bcrypt ignores everything after byte 72")
    void plainBcryptTruncatesAt72Bytes() {
        // given
        char[] first72 = "a".repeat(72).toCharArray();
        char[] longer = ("a".repeat(72) + "-and-anything-else").toCharArray();

        // when: hash directly with Bouncy Castle, without this class's length check
        String stored = OpenBSDBCrypt.generate("2b", first72, Bytes.random(16), 4);

        // then: a different, longer password verifies
        assertThat(OpenBSDBCrypt.checkPassword(stored, longer)).isTrue();
    }

    @Test
    void thisClassRefusesPasswordsLongerThan72Bytes() {
        char[] tooLong = "a".repeat(73).toCharArray();

        assertThatThrownBy(() -> fast.hash(tooLong)).isInstanceOf(IllegalArgumentException.class);
        assertThat(fast.verify(tooLong, fast.hash("a".repeat(72).toCharArray()))).isFalse();
    }

    @Test
    void theLimitIsInBytesNotCharacters() {
        // "é" is 2 bytes in UTF-8, so 36 of them fill the 72 bytes
        assertThat(Bcrypt.utf8Length("é".repeat(36).toCharArray())).isEqualTo(72);
        assertThatThrownBy(() -> fast.hash("é".repeat(37).toCharArray())).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void lowerCostHashesNeedARehash() {
        String old = new Bcrypt(4).hash("pw".toCharArray());

        assertThat(new Bcrypt(5).needsRehash(old)).isTrue();
        assertThat(new Bcrypt(4).needsRehash(old)).isFalse();
    }
}
