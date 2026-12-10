package com.org.learning.caas.server.service;

import com.org.learning.caas.server.domain.Application;

/** An application with the current counts of its keys. */
public record ApplicationSummary(Application application, KeyCounts keyCounts) {
}
