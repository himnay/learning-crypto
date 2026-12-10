package com.org.learning.caas.server.api.crypto;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.org.learning.caas.server.api.Base64Fields;
import com.org.learning.caas.server.api.crypto.CryptoDtos.CiphertextResponse;
import com.org.learning.caas.server.api.crypto.CryptoDtos.DecodeRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.DecodeResponse;
import com.org.learning.caas.server.api.crypto.CryptoDtos.DecryptRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.EncryptRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.PlaintextResponse;
import com.org.learning.caas.server.api.crypto.CryptoDtos.ReencryptRequest;
import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.domain.CaasJwe;
import com.org.learning.caas.server.security.ApiKeyInterceptor;
import com.org.learning.caas.server.security.ApplicationApi;
import com.org.learning.caas.server.service.CryptoService;
import com.org.learning.caas.server.service.CryptoService.Opened;

@ApplicationApi
@RestController
@RequestMapping("/api/v1/crypto")
public class CryptoController {

    private final CryptoService crypto;

    public CryptoController(CryptoService crypto) {
        this.crypto = crypto;
    }

    @PostMapping("/encrypt")
    public CiphertextResponse encrypt(@RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
            @RequestBody EncryptRequest request) {
        CaasJwe token = crypto.encrypt(caller, request.keyAlias(),
                Base64Fields.required("plaintext", request.plaintext()), Base64Fields.optional("aad", request.aad()));
        return new CiphertextResponse(token.header().kid(), token.compact());
    }

    @PostMapping("/decrypt")
    public PlaintextResponse decrypt(@RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
            @RequestBody DecryptRequest request) {
        Opened opened = crypto.decrypt(caller, request.ciphertext(), Base64Fields.optional("aad", request.aad()));
        return new PlaintextResponse(opened.alias(), Base64Fields.encode(opened.bytes()));
    }

    @PostMapping("/reencrypt")
    public CiphertextResponse reencrypt(@RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
            @RequestBody ReencryptRequest request) {
        CaasJwe token = crypto.reencrypt(caller, request.ciphertext(), Base64Fields.optional("aad", request.aad()),
                request.targetKeyAlias());
        return new CiphertextResponse(token.header().kid(), token.compact());
    }

    /** Shows a JWE's five parts without using any key. */
    @PostMapping("/decode")
    public DecodeResponse decode(@RequestBody DecodeRequest request) {
        return new DecodeResponse(crypto.decode(request.token()));
    }
}
