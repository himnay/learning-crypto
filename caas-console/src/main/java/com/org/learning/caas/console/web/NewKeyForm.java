package com.org.learning.caas.console.web;

import java.util.List;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

/** The Request new key form, and the choices it offers. */
public record NewKeyForm(@NotBlank(message = "Choose a profile") String profile,
        @NotBlank(message = "Choose an environment") String environment,
        @NotNull(message = "Choose a validity") Integer validityYears, String description) {

    /** The server's six key profiles, in its order. */
    public static final List<String> PROFILES =
            List.of("JWE-A128KW", "JWE-A256KW", "HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512", "AES256-KW");
    public static final List<String> ENVIRONMENTS = List.of("DEV", "SIT", "UAT", "PROD");
    public static final List<Integer> VALIDITY_YEARS = List.of(1, 2);

    /** The form as it first appears: a one-year key. */
    public static NewKeyForm blank() {
        return new NewKeyForm(null, null, 1, null);
    }

    /** A blank description reaches the server as null. */
    public String descriptionOrNull() {
        return description == null || description.isBlank() ? null : description.strip();
    }
}
