package com.org.learning.caas.server.api;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;

import com.org.learning.caas.server.support.IntegrationTest;

class OpenApiTest extends IntegrationTest {

    @Test
    void cryptoGroupDocumentsTheServiceEndpoints() throws Exception {
        mvc.perform(get("/v3/api-docs/crypto")).andExpect(status().isOk())
                .andExpect(jsonPath("$.paths['/api/v1/crypto/encrypt']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/crypto/resign']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/crypto/datakey/rewrap']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/keys']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/admin/apps']").doesNotExist())
                .andExpect(jsonPath("$.components.securitySchemes.apiKey.name").value("X-API-Key"))
                .andExpect(jsonPath("$.components.securitySchemes.apiKey.in").value("header"))
                .andExpect(jsonPath("$.components.schemas.EncryptRequest.properties.plaintext.example").value("aGVsbG8="))
                .andExpect(content().string(not(containsString("caas.caller"))));
    }

    @Test
    void adminGroupDocumentsTheConsoleEndpoints() throws Exception {
        mvc.perform(get("/v3/api-docs/admin"))
                .andExpect(jsonPath("$.paths['/api/v1/admin/keys/{alias}/rotate']").exists())
                .andExpect(jsonPath("$.paths['/api/v1/crypto/encrypt']").doesNotExist());
    }

    @Test
    void swaggerUiNeedsNoKey() throws Exception {
        mvc.perform(get("/swagger-ui/index.html")).andExpect(status().isOk());
    }
}
