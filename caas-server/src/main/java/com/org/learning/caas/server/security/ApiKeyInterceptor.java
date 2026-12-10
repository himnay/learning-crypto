package com.org.learning.caas.server.security;

import java.lang.annotation.Annotation;
import java.security.MessageDigest;

import org.springframework.stereotype.Component;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

import com.org.learning.caas.server.config.CaasProperties;
import com.org.learning.caas.server.domain.Application;
import com.org.learning.caas.server.error.CaasException;
import com.org.learning.caas.server.error.ErrorCode;
import com.org.learning.caas.server.service.ApplicationService;
import com.org.learning.crypto.common.Bytes;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Checks the {@code X-API-Key} header on {@code /api/v1/**}. The handler's marker decides which key it needs:
 * {@link AdminApi} needs the admin key, compared in constant time, and {@link ApplicationApi} needs a registered
 * application's key. A handler with neither marker is refused, so a forgotten marker fails closed.
 */
@Component
public class ApiKeyInterceptor implements HandlerInterceptor {

    public static final String HEADER = "X-API-Key";
    public static final String CALLER = "caas.caller";

    private final byte[] adminKey;
    private final ApplicationService applications;

    public ApiKeyInterceptor(CaasProperties properties, ApplicationService applications) {
        this.adminKey = Bytes.utf8(properties.adminApiKey());
        this.applications = applications;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        String key = request.getHeader(HEADER);
        if (key == null || key.isEmpty()) {
            throw unauthorized();
        }
        if (marked(handler, AdminApi.class)) {
            if (!MessageDigest.isEqual(Bytes.utf8(key), adminKey)) {
                throw unauthorized();
            }
            return true;
        }
        if (marked(handler, ApplicationApi.class)) {
            Application caller = applications.authenticate(key).orElseThrow(ApiKeyInterceptor::unauthorized);
            request.setAttribute(CALLER, caller);
            return true;
        }
        throw unauthorized();
    }

    private static boolean marked(Object handler, Class<? extends Annotation> marker) {
        return handler instanceof HandlerMethod method && method.getBeanType().isAnnotationPresent(marker);
    }

    private static CaasException unauthorized() {
        return new CaasException(ErrorCode.UNAUTHORIZED, "missing or invalid API key");
    }
}
