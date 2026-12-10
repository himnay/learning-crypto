package com.org.learning.caas.console.web;

import java.io.IOException;
import java.util.Set;

import org.springframework.web.servlet.HandlerInterceptor;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * The console has no login: it trusts whoever can reach it on 127.0.0.1. A web page open in the operator's browser
 * could still submit forms to it (cross-site request forgery) and, say, disable a production key. So a request that
 * changes something must come from the console's own pages. Browsers state where a request comes from in
 * {@code Sec-Fetch-Site} and {@code Origin}; a request that names another site is refused with 403. Tools that send
 * neither header, such as curl, are not browsers and pass.
 */
public class SameOriginGuard implements HandlerInterceptor {

    private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "OPTIONS");

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
            throws IOException {
        if (SAFE_METHODS.contains(request.getMethod()) || fromThisOrigin(request)) {
            return true;
        }
        response.sendError(HttpServletResponse.SC_FORBIDDEN, "cross-site request refused");
        return false;
    }

    static boolean fromThisOrigin(HttpServletRequest request) {
        String site = request.getHeader("Sec-Fetch-Site");
        if (site != null && !site.equals("same-origin")) {
            return false;
        }
        String origin = request.getHeader("Origin");
        return origin == null || origin.equalsIgnoreCase(ownOrigin(request));
    }

    private static String ownOrigin(HttpServletRequest request) {
        String scheme = request.getScheme();
        int port = request.getServerPort();
        boolean defaultPort = ("http".equals(scheme) && port == 80) || ("https".equals(scheme) && port == 443);
        return scheme + "://" + request.getServerName() + (defaultPort ? "" : ":" + port);
    }
}
