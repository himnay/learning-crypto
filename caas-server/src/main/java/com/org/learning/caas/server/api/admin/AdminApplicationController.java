package com.org.learning.caas.server.api.admin;

import java.util.List;
import java.util.UUID;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.org.learning.caas.server.api.admin.AdminDtos.ApplicationResponse;
import com.org.learning.caas.server.api.admin.AdminDtos.RegisterApplicationRequest;
import com.org.learning.caas.server.api.admin.AdminDtos.RegisteredApplicationResponse;
import com.org.learning.caas.server.config.OpenApiConfig;
import com.org.learning.caas.server.security.AdminApi;
import com.org.learning.caas.server.service.ApplicationService;

import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;

@AdminApi
@RestController
@RequestMapping("/api/v1/admin/apps")
@Tag(name = "Admin: applications",
        description = "Register the applications that use CaaS and issue their API keys. Takes the admin key.")
@SecurityRequirement(name = OpenApiConfig.API_KEY)
public class AdminApplicationController {

    private final ApplicationService applications;

    public AdminApplicationController(ApplicationService applications) {
        this.applications = applications;
    }

    /** The response is the only time the API key is shown. */
    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public RegisteredApplicationResponse register(@RequestBody RegisterApplicationRequest request) {
        return RegisteredApplicationResponse.of(
                applications.register(request.name(), request.owner(), request.description()));
    }

    @GetMapping
    public List<ApplicationResponse> list() {
        return applications.list().stream().map(ApplicationResponse::of).toList();
    }

    @GetMapping("/{appId}")
    public ApplicationResponse get(@PathVariable UUID appId) {
        return ApplicationResponse.of(applications.get(appId));
    }
}
