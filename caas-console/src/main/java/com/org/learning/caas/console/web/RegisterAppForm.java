package com.org.learning.caas.console.web;

import jakarta.validation.constraints.NotBlank;

/** The Register application form. */
public record RegisterAppForm(@NotBlank(message = "Name is required") String name,
        @NotBlank(message = "Owner is required") String owner, String description) {

    /** A blank description reaches the server as null. */
    public String descriptionOrNull() {
        return description == null || description.isBlank() ? null : description.strip();
    }
}
