package com.org.learning.caas.server.domain;

import static com.org.learning.caas.server.domain.CaasJweTest.b64;
import static com.org.learning.caas.server.domain.KeyProfile.HMAC_SHA256;
import static com.org.learning.caas.server.domain.KeyProfile.HMAC_SHA384;
import static com.org.learning.caas.server.domain.KeyProfile.HMAC_SHA512;
import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.Test;

import com.nimbusds.jose.JWEObject;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.AESDecrypter;
import com.nimbusds.jose.crypto.MACVerifier;
import com.org.learning.crypto.common.Bytes;
import com.org.learning.crypto.common.CryptoException;

class JoseCryptoTest {

    static final String KID = "20261209171050847";

    static JweHeader header(String alg) {
        return new JweHeader(alg, "A256GCM", KID, "caas-ciphertext");
    }

    static byte[] kekFor(String alg) {
        return Bytes.random(alg.equals("A128KW") ? 16 : 32);
    }

    static String flip(String segment) {
        return b64(Bytes.withBitFlipped(Base64.getUrlDecoder().decode(segment), 0));
    }

    @Test
    void roundTripsUnderA256kwAndA128kw() {
        for (String alg : List.of("A128KW", "A256KW")) {
            byte[] kek = kekFor(alg);
            for (byte[] aad : List.of(new byte[0], Bytes.utf8("ctx"))) {
                for (byte[] plaintext : List.of(Bytes.utf8("hello"), new byte[0])) {
                    CaasJwe token = JoseCrypto.encrypt(header(alg), kek, plaintext, aad);
                    assertThat(token.header()).isEqualTo(header(alg));
                    assertThat(JoseCrypto.decrypt(CaasJwe.parse(token.compact()), kek, aad)).isEqualTo(plaintext);
                }
            }
        }
    }

    @Test
    void everyTokenGetsItsOwnCek() {
        byte[] kek = Bytes.random(32);
        CaasJwe a = JoseCrypto.encrypt(header("A256KW"), kek, Bytes.utf8("same"), new byte[0]);
        CaasJwe b = JoseCrypto.encrypt(header("A256KW"), kek, Bytes.utf8("same"), new byte[0]);
        assertThat(a.encryptedKey()).isNotEqualTo(b.encryptedKey());
        assertThat(a.iv()).isNotEqualTo(b.iv());
        assertThat(a.ciphertext()).isNotEqualTo(b.ciphertext());
    }

    @Test
    void associatedDataFollowsRfc7516() {
        String h = header("A256KW").encode();
        assertThat(JoseCrypto.associatedData(h, new byte[0])).isEqualTo(h.getBytes(US_ASCII));
        assertThat(JoseCrypto.associatedData(h, Bytes.utf8("ctx"))).isEqualTo((h + ".Y3R4").getBytes(US_ASCII));
    }

    @Test
    void anyChangedSegmentWrongAadOrWrongKekFails() {
        byte[] kek = Bytes.random(32);
        byte[] aad = Bytes.utf8("ctx");
        CaasJwe t = JoseCrypto.encrypt(header("A256KW"), kek, Bytes.utf8("hello"), aad);
        String otherKid = new JweHeader("A256KW", "A256GCM", "20261209171050848", "caas-ciphertext").encode();
        String asDataKey = new JweHeader("A256KW", "A256GCM", KID, "caas-dek").encode();
        List<CaasJwe> changed = List.of(
                new CaasJwe(otherKid, t.encryptedKey(), t.iv(), t.ciphertext(), t.tag()),
                new CaasJwe(asDataKey, t.encryptedKey(), t.iv(), t.ciphertext(), t.tag()),
                new CaasJwe(t.protectedHeader(), flip(t.encryptedKey()), t.iv(), t.ciphertext(), t.tag()),
                new CaasJwe(t.protectedHeader(), t.encryptedKey(), flip(t.iv()), t.ciphertext(), t.tag()),
                new CaasJwe(t.protectedHeader(), t.encryptedKey(), t.iv(), flip(t.ciphertext()), t.tag()),
                new CaasJwe(t.protectedHeader(), t.encryptedKey(), t.iv(), t.ciphertext(), flip(t.tag())));
        for (CaasJwe c : changed) {
            assertThatThrownBy(() -> JoseCrypto.decrypt(c, kek, aad)).isInstanceOf(CryptoException.class);
        }
        assertThatThrownBy(() -> JoseCrypto.decrypt(t, kek, Bytes.utf8("ctX"))).isInstanceOf(CryptoException.class);
        assertThatThrownBy(() -> JoseCrypto.decrypt(t, kek, new byte[0])).isInstanceOf(CryptoException.class);
        assertThatThrownBy(() -> JoseCrypto.decrypt(t, Bytes.random(32), aad)).isInstanceOf(CryptoException.class);
        assertThatThrownBy(() -> JoseCrypto.decrypt(t, Bytes.random(16), aad)).isInstanceOf(CryptoException.class);
    }

    @Test
    void nimbusDecryptsOurJwe() throws Exception {
        byte[] plaintext = Bytes.utf8("hello, standard JOSE");
        for (String alg : List.of("A128KW", "A256KW")) {
            byte[] kek = kekFor(alg);
            JWEObject jwe = JWEObject.parse(JoseCrypto.encrypt(header(alg), kek, plaintext, new byte[0]).compact());
            jwe.decrypt(new AESDecrypter(kek));
            assertThat(jwe.getPayload().toBytes()).isEqualTo(plaintext);
            assertThat(jwe.getHeader().getKeyID()).isEqualTo(KID);
        }
    }

    @Test
    void nimbusVerifiesOurDetachedJws() throws Exception {
        byte[] message = Bytes.utf8("message to sign");
        for (KeyProfile profile : List.of(HMAC_SHA256, HMAC_SHA384, HMAC_SHA512)) {
            byte[] key = Bytes.random(profile.materialLength());
            CaasJws token = JoseCrypto.sign(new JwsHeader(profile.joseAlg(), KID, "caas-sig"), profile.mac(key), message);
            assertThat(JWSObject.parse(token.compact(), new Payload(message)).verify(new MACVerifier(key))).isTrue();
        }
    }

    @Test
    void jwsVerifyFailsForAnotherMessageOrKey() {
        byte[] key = Bytes.random(32);
        byte[] message = Bytes.utf8("m");
        CaasJws token = JoseCrypto.sign(new JwsHeader("HS256", KID, "caas-sig"), HMAC_SHA256.mac(key), message);
        assertThat(JoseCrypto.verify(CaasJws.parse(token.compact()), HMAC_SHA256.mac(key), message)).isTrue();
        assertThat(JoseCrypto.verify(token, HMAC_SHA256.mac(key), Bytes.utf8("n"))).isFalse();
        assertThat(JoseCrypto.verify(token, HMAC_SHA256.mac(Bytes.random(32)), message)).isFalse();
    }

    @Test
    void headerAlgorithmMustMatchTheKey() {
        byte[] key = Bytes.random(32);
        byte[] message = Bytes.utf8("m");
        String hs384 = new JwsHeader("HS384", KID, "caas-sig").encode();
        byte[] macWithTheKeysOwnAlgorithm = HMAC_SHA256.mac(key).tag((hs384 + "." + b64(message)).getBytes(US_ASCII));
        assertThat(JoseCrypto.verify(new CaasJws(hs384, b64(macWithTheKeysOwnAlgorithm)), HMAC_SHA256.mac(key), message))
                .isFalse();
        assertThatThrownBy(() -> JoseCrypto.sign(new JwsHeader("HS384", KID, "caas-sig"), HMAC_SHA256.mac(key), message))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> JoseCrypto.encrypt(header("A256KW"), Bytes.random(16), message, new byte[0]))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
