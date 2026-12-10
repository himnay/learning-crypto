package com.org.learning.caas.server.api;

import static com.org.learning.caas.server.support.ApiFixtures.json;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Base64;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.test.web.servlet.ResultActions;

import com.jayway.jsonpath.JsonPath;
import com.org.learning.caas.server.domain.CaasJwe;
import com.org.learning.caas.server.domain.CaasJws;
import com.org.learning.caas.server.domain.JweHeader;
import com.org.learning.caas.server.domain.JwsHeader;
import com.org.learning.caas.server.support.ApiFixtures;
import com.org.learning.caas.server.support.IntegrationTest;

class SignDataKeyHashApiTest extends IntegrationTest {

    String read(ResultActions r, String path) throws Exception {
        return JsonPath.read(r.andReturn().getResponse().getContentAsString(), path);
    }

    @ParameterizedTest
    @ValueSource(strings = {"HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512"})
    void signsAndVerifies(String profile) throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), profile, "DEV", 1);
        String sig = read(fixtures.post("/api/v1/crypto/sign", app.apiKey(),
                json("{'keyAlias':'%s','message':'aGVsbG8='}".formatted(alias))).andExpect(status().isOk()), "$.signature");
        assertThat(sig).contains("..");
        assertThat(CaasJws.parse(sig).header()).isEqualTo(new JwsHeader("HS" + profile.substring(8), alias, "caas-sig"));
        fixtures.post("/api/v1/crypto/verify", app.apiKey(),
                        json("{'message':'aGVsbG8=','signature':'%s'}".formatted(sig)))
                .andExpect(jsonPath("$.valid").value(true)).andExpect(jsonPath("$.keyAlias").value(alias));
        fixtures.post("/api/v1/crypto/verify", app.apiKey(),
                        json("{'message':'aGVsbG8h','signature':'%s'}".formatted(sig)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.valid").value(false));
    }

    @Test
    void verifyAnswersFalseWhenTheHeaderAlgIsNotTheKeys() throws Exception {
        var app = fixtures.registerApp();
        String alias = fixtures.createKey(app.id(), "HMAC-SHA256", "DEV", 1);
        CaasJws sig = CaasJws.parse(read(fixtures.post("/api/v1/crypto/sign", app.apiKey(),
                json("{'keyAlias':'%s','message':'aGVsbG8='}".formatted(alias))), "$.signature"));
        String relabelled = new CaasJws(new JwsHeader("HS512", alias, "caas-sig").encode(), sig.signature()).compact();
        fixtures.post("/api/v1/crypto/verify", app.apiKey(),
                        json("{'message':'aGVsbG8=','signature':'%s'}".formatted(relabelled)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keyAlias").value(alias))
                .andExpect(jsonPath("$.valid").value(false));
    }

    @Test
    void graceKeyVerifiesButRefusesToSign() throws Exception {
        var app = fixtures.registerApp();
        String old = fixtures.createKey(app.id(), "HMAC-SHA256", "PROD", 2);
        String sig = read(fixtures.post("/api/v1/crypto/sign", app.apiKey(),
                json("{'keyAlias':'%s','message':''}".formatted(old))), "$.signature");
        fixtures.rotate(old);
        fixtures.post("/api/v1/crypto/verify", app.apiKey(), json("{'message':'','signature':'%s'}".formatted(sig)))
                .andExpect(jsonPath("$.valid").value(true));
        fixtures.post("/api/v1/crypto/sign", app.apiKey(), json("{'keyAlias':'%s','message':''}".formatted(old)))
                .andExpect(jsonPath("$.code").value("KEY_ROTATED"));
    }

    @Test
    void encryptionKeyCannotSignAndHmacKeyCannotWrap() throws Exception {
        var app = fixtures.registerApp();
        String aes = fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1);
        String hmac = fixtures.createKey(app.id(), "HMAC-SHA256", "DEV", 1);
        fixtures.post("/api/v1/crypto/sign", app.apiKey(), json("{'keyAlias':'%s','message':''}".formatted(aes)))
                .andExpect(jsonPath("$.code").value("WRONG_KEY_USAGE"));
        fixtures.post("/api/v1/crypto/datakey", app.apiKey(), json("{'keyAlias':'%s'}".formatted(hmac)))
                .andExpect(jsonPath("$.code").value("WRONG_KEY_USAGE"));
    }

    @Test
    void dataKeysAre256BitsByDefaultOr128AndNothingElse() throws Exception {
        var app = fixtures.registerApp();
        String kek = fixtures.createKey(app.id(), "AES256-KW", "PROD", 2);
        var dflt = fixtures.post("/api/v1/crypto/datakey", app.apiKey(), json("{'keyAlias':'%s'}".formatted(kek)))
                .andExpect(status().isOk());
        assertThat(Base64.getDecoder().decode(read(dflt, "$.plaintextKey"))).hasSize(32);
        CaasJwe wrapped = CaasJwe.parse(read(dflt, "$.encryptedKey"));
        assertThat(wrapped.header()).isEqualTo(new JweHeader("A256KW", "A256GCM", kek, "caas-dek"));
        assertThat(wrapped.ciphertextBytes()).hasSize(32);
        var small = fixtures.post("/api/v1/crypto/datakey", app.apiKey(),
                json("{'keyAlias':'%s','keyBits':128}".formatted(kek)));
        assertThat(Base64.getDecoder().decode(read(small, "$.plaintextKey"))).hasSize(16);
        fixtures.post("/api/v1/crypto/datakey", app.apiKey(), json("{'keyAlias':'%s','keyBits':192}".formatted(kek)))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void decryptAndRewrapReturnTheSameDataKey() throws Exception {
        var app = fixtures.registerApp();
        String kek = fixtures.createKey(app.id(), "AES256-KW", "PROD", 2);
        var made = fixtures.post("/api/v1/crypto/datakey", app.apiKey(), json("{'keyAlias':'%s'}".formatted(kek)));
        String plain = read(made, "$.plaintextKey");
        String wrapped = read(made, "$.encryptedKey");
        fixtures.post("/api/v1/crypto/datakey/decrypt", app.apiKey(), json("{'encryptedKey':'%s'}".formatted(wrapped)))
                .andExpect(jsonPath("$.plaintextKey").value(plain));
        String next = fixtures.rotate(kek);
        String rewrapped = read(fixtures.post("/api/v1/crypto/datakey/rewrap", app.apiKey(),
                        json("{'encryptedKey':'%s'}".formatted(wrapped))).andExpect(jsonPath("$.keyAlias").value(next)),
                "$.encryptedKey");
        fixtures.post("/api/v1/crypto/datakey/decrypt", app.apiKey(), json("{'encryptedKey':'%s'}".formatted(rewrapped)))
                .andExpect(jsonPath("$.plaintextKey").value(plain));
        fixtures.post("/api/v1/crypto/datakey/decrypt", app.apiKey(),
                        json("{'encryptedKey':'%s'}".formatted(ApiFixtures.tamper(wrapped))))
                .andExpect(jsonPath("$.code").value("DECRYPTION_FAILED"));
    }

    @Test
    void ciphertextTokenIsRefusedByDataKeyDecrypt() throws Exception {
        var app = fixtures.registerApp();
        String token = fixtures.encrypt(app, fixtures.createKey(app.id(), "JWE-A256KW", "DEV", 1), "aGVsbG8=");
        fixtures.post("/api/v1/crypto/datakey/decrypt", app.apiKey(), json("{'encryptedKey':'%s'}".formatted(token)))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test
    void hashesKnownVectors() throws Exception {
        var app = fixtures.registerApp();
        Map<String, String> cases = Map.of(
                "{'algorithm':'SHA-256','data':'YWJj'}", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "{'algorithm':'SHA-256','data':''}", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "{'algorithm':'BLAKE3-256','data':''}", "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
        for (var c : cases.entrySet()) {
            fixtures.post("/api/v1/crypto/hash", app.apiKey(), json(c.getKey()))
                    .andExpect(jsonPath("$.digest").value(c.getValue()));
        }
        fixtures.post("/api/v1/crypto/hash", app.apiKey(), json("{'algorithm':'MD5','data':''}"))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }
}
