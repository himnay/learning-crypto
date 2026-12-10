package com.org.learning.caas.server.api.crypto;

import java.time.Instant;
import java.util.List;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.org.learning.caas.server.api.KeyView;
import com.org.learning.caas.server.config.OpenApiConfig;
import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.domain.KeyRecord;
import com.org.learning.caas.server.security.ApiKeyInterceptor;
import com.org.learning.caas.server.security.ApplicationApi;
import com.org.learning.caas.server.service.KeyService;

import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;

/** An application reads its own keys, for example to find the alias that replaced a rotated one. */
@ApplicationApi
@RestController
@RequestMapping("/api/v1/keys")
@Tag(name = "Keys", description = "The calling application's own keys. Takes an application key.")
@SecurityRequirement(name = OpenApiConfig.API_KEY)
public class AppKeyController {

    private final KeyService keys;

    public AppKeyController(KeyService keys) {
        this.keys = keys;
    }

    @GetMapping
    public List<KeyView> list(
            @Parameter(hidden = true) @RequestAttribute(ApiKeyInterceptor.CALLER) Application caller) {
        Instant now = keys.now();
        return keys.list(caller.id(), null, null, null).stream().map(key -> KeyView.from(key, now)).toList();
    }

    /** Another application's alias gets the same 404 as an unknown one. */
    @GetMapping("/{alias}")
    public KeyView get(@Parameter(hidden = true) @RequestAttribute(ApiKeyInterceptor.CALLER) Application caller,
            @PathVariable String alias) {
        KeyRecord key = keys.get(alias);
        if (!key.applicationId().equals(caller.id())) {
            throw KeyService.keyNotFound(alias);
        }
        return KeyView.from(key, keys.now());
    }
}
