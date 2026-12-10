package com.org.learning.caas.console.client.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/** How many of an application's keys are in each status, and how many are due for rotation. */
@JsonIgnoreProperties(ignoreUnknown = true)
public record KeyCounts(int active, int grace, int expired, int disabled, int rotationDue) {
}
