package com.org.learning.caas.server.api.admin;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.org.learning.caas.server.api.KeyView;
import com.org.learning.caas.server.api.admin.AdminDtos.CreateKeyRequest;
import com.org.learning.caas.server.api.admin.AdminDtos.RotateKeyRequest;
import com.org.learning.caas.server.config.OpenApiConfig;
import com.org.learning.caas.server.domain.KeyRecord;
import com.org.learning.caas.server.security.AdminApi;
import com.org.learning.caas.server.service.KeyService;

import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;

@AdminApi
@RestController
@RequestMapping("/api/v1/admin")
@Tag(name = "Admin: keys", description = "Create, list, rotate, disable and enable keys. Takes the admin key.")
@SecurityRequirement(name = OpenApiConfig.API_KEY)
public class AdminKeyController {

    private final KeyService keys;

    public AdminKeyController(KeyService keys) {
        this.keys = keys;
    }

    @PostMapping("/apps/{appId}/keys")
    @ResponseStatus(HttpStatus.CREATED)
    public KeyView create(@PathVariable UUID appId, @RequestBody CreateKeyRequest request) {
        return view(keys.create(appId, request.profile(), request.environment(), request.validityYears(),
                request.description()));
    }

    @GetMapping("/apps/{appId}/keys")
    public List<KeyView> list(@PathVariable UUID appId, @RequestParam(required = false) String environment,
            @RequestParam(required = false) String status, @RequestParam(required = false) String profile) {
        Instant now = keys.now();
        return keys.list(appId, environment, status, profile).stream().map(key -> KeyView.from(key, now)).toList();
    }

    @GetMapping("/keys/{alias}")
    public KeyView get(@PathVariable String alias) {
        return view(keys.get(alias));
    }

    /**
     * The body is optional. Without a validity the new key takes the old key's; without an expiry the old key keeps
     * its own.
     */
    @PostMapping("/keys/{alias}/rotate")
    @ResponseStatus(HttpStatus.CREATED)
    public KeyView rotate(@PathVariable String alias, @RequestBody(required = false) RotateKeyRequest request) {
        return view(request == null ? keys.rotate(alias, null, null)
                : keys.rotate(alias, request.validityYears(), request.oldKeyExpiresAt()));
    }

    @PostMapping("/keys/{alias}/disable")
    public KeyView disable(@PathVariable String alias) {
        return view(keys.disable(alias));
    }

    @PostMapping("/keys/{alias}/enable")
    public KeyView enable(@PathVariable String alias) {
        return view(keys.enable(alias));
    }

    private KeyView view(KeyRecord key) {
        return KeyView.from(key, keys.now());
    }
}
