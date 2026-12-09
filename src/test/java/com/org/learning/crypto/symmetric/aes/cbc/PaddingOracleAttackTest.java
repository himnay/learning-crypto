package com.org.learning.crypto.symmetric.aes.cbc;

import com.org.learning.crypto.symmetric.aes.AesKeys;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;

import static com.org.learning.crypto.common.Bytes.utf8;
import static com.org.learning.crypto.common.Bytes.utf8String;
import static org.assertj.core.api.Assertions.assertThat;

class PaddingOracleAttackTest {

    private final SecretKey serverKey = AesKeys.generate(256);

    @Test
    @DisplayName("decrypts a captured message with only a valid/invalid padding signal, never the key")
    void recoversThePlaintextWithoutTheKey() {
        // given: a message captured off the wire, and a server that leaks padding validity
        byte[] captured = new AesCbc(serverKey).encrypt(utf8("PIN=4921; transfer 950 GBP to acct 12-34-56"));
        PaddingOracle server = new PaddingOracle(serverKey);

        // when
        byte[] recovered = PaddingOracleAttack.decrypt(captured, server::isPaddingValid);

        // then: at most 256 queries per byte (plus a few confirmations), about half that on average
        int ciphertextBlocks = captured.length / 16 - 1;
        assertThat(utf8String(recovered)).isEqualTo("PIN=4921; transfer 950 GBP to acct 12-34-56");
        assertThat(server.queries()).isLessThan(256L * 16 * ciphertextBlocks + 16L * ciphertextBlocks);
    }

    @Test
    void worksWhenThePlaintextFillsWholeBlocks() {
        // a block-aligned plaintext ends with a whole block of 0x10 padding bytes
        byte[] captured = new AesCbc(serverKey).encrypt(utf8("exactly thirty-two bytes long!!!"));

        byte[] recovered = PaddingOracleAttack.decrypt(captured, new PaddingOracle(serverKey)::isPaddingValid);

        assertThat(utf8String(recovered)).isEqualTo("exactly thirty-two bytes long!!!");
    }
}
