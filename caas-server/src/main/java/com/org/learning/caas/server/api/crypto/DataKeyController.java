package com.org.learning.caas.server.api.crypto;

import java.util.Arrays;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.org.learning.caas.server.api.Base64Fields;
import com.org.learning.caas.server.api.crypto.CryptoDtos.DataKeyDecryptRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.DataKeyPlaintextResponse;
import com.org.learning.caas.server.api.crypto.CryptoDtos.DataKeyRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.DataKeyResponse;
import com.org.learning.caas.server.api.crypto.CryptoDtos.DataKeyRewrapRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.EncryptedDataKeyResponse;
import com.org.learning.caas.server.config.OpenApiConfig;
import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.domain.CaasJwe;
import com.org.learning.caas.server.security.ApiKeyInterceptor;
import com.org.learning.caas.server.security.ApplicationApi;
import com.org.learning.caas.server.service.CryptoService;
import com.org.learning.caas.server.service.CryptoService.DataKey;
import com.org.learning.caas.server.service.CryptoService.Opened;

import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;

/**
 * Envelope encryption: the caller encrypts its data locally with a data key, and stores the data key only as the
 * {@code caas-dek} JWE. The plain data key is in these responses and nowhere else; the server never stores it, and
 * zeroes its own copy once the response body holds it.
 */
@ApplicationApi
@RestController
@RequestMapping("/api/v1/crypto/datakey")
@Tag(name = "Data keys",
        description = "Generate, decrypt and rewrap data keys for envelope encryption. Takes an application key.")
@SecurityRequirement(name = OpenApiConfig.API_KEY)
public class DataKeyController {

    private final CryptoService crypto;

    public DataKeyController(CryptoService crypto) {
        this.crypto = crypto;
    }

    @PostMapping
    public DataKeyResponse generate(
            @Parameter(hidden = true) @RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
            @RequestBody DataKeyRequest request) {
        DataKey dataKey = crypto.generateDataKey(caller, request.keyAlias(), request.keyBits());
        try {
            return new DataKeyResponse(dataKey.alias(), Base64Fields.encode(dataKey.plaintextKey()),
                    dataKey.encryptedKey().compact());
        } finally {
            Arrays.fill(dataKey.plaintextKey(), (byte) 0);
        }
    }

    @PostMapping("/decrypt")
    public DataKeyPlaintextResponse decrypt(
            @Parameter(hidden = true) @RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
            @RequestBody DataKeyDecryptRequest request) {
        Opened opened = crypto.decryptDataKey(caller, request.encryptedKey());
        try {
            return new DataKeyPlaintextResponse(opened.alias(), Base64Fields.encode(opened.bytes()));
        } finally {
            Arrays.fill(opened.bytes(), (byte) 0);
        }
    }

    /** Without a target, the data key moves to the newest key of its wrapping key's rotation chain. */
    @PostMapping("/rewrap")
    public EncryptedDataKeyResponse rewrap(
            @Parameter(hidden = true) @RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
            @RequestBody DataKeyRewrapRequest request) {
        CaasJwe token = crypto.rewrapDataKey(caller, request.encryptedKey(), request.targetKeyAlias());
        return new EncryptedDataKeyResponse(token.header().kid(), token.compact());
    }
}
