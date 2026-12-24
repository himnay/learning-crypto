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
import com.org.learning.caas.server.api.crypto.CryptoDtos.HashRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.HashResponse;
import com.org.learning.caas.server.api.crypto.CryptoDtos.PlaintextResponse;
import com.org.learning.caas.server.api.crypto.CryptoDtos.ReencryptRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.ResignRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.SignRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.SignatureResponse;
import com.org.learning.caas.server.api.crypto.CryptoDtos.VerifyRequest;
import com.org.learning.caas.server.api.crypto.CryptoDtos.VerifyResponse;
import com.org.learning.caas.server.config.OpenApiConfig;
import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.domain.CaasJwe;
import com.org.learning.caas.server.domain.CaasJws;
import com.org.learning.caas.server.domain.HashAlgorithm;
import com.org.learning.caas.server.security.ApiKeyInterceptor;
import com.org.learning.caas.server.security.ApplicationApi;
import com.org.learning.caas.server.service.CryptoService;
import com.org.learning.caas.server.service.CryptoService.Opened;
import com.org.learning.caas.server.service.CryptoService.Verified;
import com.org.learning.crypto.common.Bytes;

import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;

@ApplicationApi
@RestController
@RequestMapping("/api/v1/crypto")
@Tag(name = "Crypto",
        description = "Encrypt, decrypt, re-encrypt, decode, sign, verify, re-sign and hash. Takes an application key.")
@SecurityRequirement(name = OpenApiConfig.API_KEY)
public class CryptoController {

    private final CryptoService crypto;

    public CryptoController(CryptoService crypto) {
        this.crypto = crypto;
    }

    @PostMapping("/encrypt")
    public CiphertextResponse encrypt(
            @Parameter(hidden = true) @RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
            @RequestBody EncryptRequest request) {
        CaasJwe token = crypto.encrypt(caller, request.keyAlias(),
                Base64Fields.required("plaintext", request.plaintext()), Base64Fields.optional("aad", request.aad()));
        return new CiphertextResponse(token.header().kid(), token.compact());
    }

    @PostMapping("/decrypt")
    public PlaintextResponse decrypt(
            @Parameter(hidden = true) @RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
            @RequestBody DecryptRequest request) {
        Opened opened = crypto.decrypt(caller, request.ciphertext(), Base64Fields.optional("aad", request.aad()));
        return new PlaintextResponse(opened.alias(), Base64Fields.encode(opened.bytes()));
    }

    @PostMapping("/reencrypt")
    public CiphertextResponse reencrypt(
            @Parameter(hidden = true) @RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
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

    @PostMapping("/sign")
    public SignatureResponse sign(
            @Parameter(hidden = true) @RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
            @RequestBody SignRequest request) {
        CaasJws signature = crypto.sign(caller, request.keyAlias(),
                Base64Fields.required("message", request.message()));
        return new SignatureResponse(signature.header().kid(), signature.compact());
    }

    /** A signature that doesn't match is {@code valid: false} with status 200. */
    @PostMapping("/verify")
    public VerifyResponse verify(
            @Parameter(hidden = true) @RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
            @RequestBody VerifyRequest request) {
        Verified verified = crypto.verify(caller, Base64Fields.required("message", request.message()),
                request.signature());
        return new VerifyResponse(verified.alias(), verified.valid());
    }

    /** The signing counterpart of {@code reencrypt}. A signature that doesn't match is refused, never replaced. */
    @PostMapping("/resign")
    public SignatureResponse resign(
            @Parameter(hidden = true) @RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
            @RequestBody ResignRequest request) {
        CaasJws signature = crypto.resign(caller, Base64Fields.required("message", request.message()),
                request.signature(), request.targetKeyAlias());
        return new SignatureResponse(signature.header().kid(), signature.compact());
    }

    /** Uses no key; the caller still authenticates with its API key. */
    @PostMapping("/hash")
    public HashResponse hash(@RequestBody HashRequest request) {
        HashAlgorithm algorithm = HashAlgorithm.fromName(request.algorithm());
        byte[] digest = algorithm.function().hash(Base64Fields.required("data", request.data()));
        return new HashResponse(algorithm.displayName(), Bytes.hex(digest));
    }
}
