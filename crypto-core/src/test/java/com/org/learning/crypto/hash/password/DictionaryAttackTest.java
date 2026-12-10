package com.org.learning.crypto.hash.password;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.hash.nonkeyed.sha2.Sha2;
import com.org.learning.crypto.hash.password.argon2.Argon2id;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class DictionaryAttackTest {

    private static final List<String> WORDLIST =
            List.of("123456", "password", "qwerty", "letmein", "dragon", "sunshine", "iloveyou", "monkey");

    @Test
    void unsaltedFastHashesFallToOnePrecomputedTable() {
        // given: a leaked table of unsalted SHA-256 hashes; two users picked the same password
        String alice = Sha2.SHA_256.hex(Bytes.utf8("sunshine"));
        String bob = Sha2.SHA_256.hex(Bytes.utf8("sunshine"));

        // when: the attacker hashes the wordlist once
        Map<String, String> table = DictionaryAttack.precompute(WORDLIST, Sha2.SHA_256);

        // then: equal passwords have equal hashes, and each one is a map lookup
        assertThat(alice).isEqualTo(bob);
        assertThat(DictionaryAttack.lookup(table, alice)).contains("sunshine");
    }

    @Test
    void saltedHashesMakeThePrecomputedTableUseless() {
        // given
        Argon2id argon2 = new Argon2id(1_024, 1, 1);
        String alice = argon2.hash("sunshine".toCharArray());
        String bob = argon2.hash("sunshine".toCharArray());
        Map<String, String> table = DictionaryAttack.precompute(WORDLIST, Sha2.SHA_256);

        // when / then: same password, different stored hashes, and nothing in the table matches
        assertThat(alice).isNotEqualTo(bob);
        assertThat(DictionaryAttack.lookup(table, alice)).isEmpty();
    }

    @Test
    void aWeakPasswordStillFallsButEveryGuessCostsAFullHashPerUser() {
        // given
        Argon2id argon2 = new Argon2id(1_024, 1, 1);
        String weak = argon2.hash("dragon".toCharArray());
        String strong = argon2.hash("vivid-tulip-quarry-anchor-91".toCharArray());

        // when
        DictionaryAttack.Result weakResult = DictionaryAttack.guess(argon2, weak, WORDLIST);
        DictionaryAttack.Result strongResult = DictionaryAttack.guess(argon2, strong, WORDLIST);

        // then
        assertThat(weakResult.password()).contains("dragon");
        assertThat(weakResult.guesses()).isEqualTo(WORDLIST.indexOf("dragon") + 1);
        assertThat(strongResult.password()).isEmpty();
        assertThat(strongResult.guesses()).isEqualTo(WORDLIST.size());
    }
}
