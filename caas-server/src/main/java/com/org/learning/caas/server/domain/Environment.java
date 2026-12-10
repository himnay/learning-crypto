package com.org.learning.caas.server.domain;

import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;

/** The environment a key belongs to. */
public enum Environment {
    DEV, SIT, UAT, PROD;

    public static Environment fromName(String name) {
        for (Environment environment : values()) {
            if (environment.name().equals(name)) {
                return environment;
            }
        }
        throw new CaasException(ErrorCode.INVALID_REQUEST, "environment must be one of DEV, SIT, UAT, PROD");
    }
}
