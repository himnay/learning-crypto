package com.org.learning.crypto.symmetric.aes.ctr;

import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.symmetric.aes.AesKeys;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import java.util.Arrays;

import static com.org.learning.crypto.symmetric.aes.Sp80038a.CTR;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.CTR_INITIAL_COUNTER;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.KEY;
import static com.org.learning.crypto.symmetric.aes.Sp80038a.PLAINTEXT;
import static org.assertj.core.api.Assertions.assertThat;

class CtrFromScratchTest {

    @Test
    void matchesSp80038a() {
        assertThat(CtrFromScratch.apply(KEY, CTR_INITIAL_COUNTER, PLAINTEXT)).isEqualTo(CTR);
        assertThat(CtrFromScratch.apply(KEY, CTR_INITIAL_COUNTER, CTR)).isEqualTo(PLAINTEXT);
    }

    @Test
    void producesExactlyWhatTheJdkProducesIncludingPartialBlocks() {
        for (int length = 0; length <= 100; length += 3) {
            byte[] key = Bytes.random(16 + 8 * (length % 3));
            byte[] counterBlock = Bytes.random(16);
            byte[] plaintext = Bytes.random(length);

            assertThat(CtrFromScratch.apply(key, counterBlock, plaintext))
                    .isEqualTo(new AesCtr(AesKeys.of(key)).run(Cipher.ENCRYPT_MODE, counterBlock, plaintext));
        }
    }

    @Test
    void theCounterCarriesAcrossBytesLikeTheJdk() {
        // given: a counter block one step away from carrying into the nonce bytes
        byte[] key = Bytes.random(16);
        byte[] nearlyOverflowing = Bytes.fromHex("00000000000000000000000000ffffff");

        // when / then
        assertThat(CtrFromScratch.apply(key, nearlyOverflowing, new byte[64]))
                .isEqualTo(new AesCtr(AesKeys.of(key)).run(Cipher.ENCRYPT_MODE, nearlyOverflowing, new byte[64]));
        byte[] counter = nearlyOverflowing.clone();
        CtrFromScratch.increment(counter);
        assertThat(Bytes.hex(counter)).isEqualTo("00000000000000000000000001000000");
        assertThat(Arrays.copyOf(counter, 12)).containsOnly(0);
    }
}
