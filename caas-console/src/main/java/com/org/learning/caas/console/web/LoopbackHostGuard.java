package com.org.learning.caas.console.web;

import java.io.IOException;
import java.util.Locale;
import java.util.Set;

import org.springframework.web.servlet.HandlerInterceptor;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * The console listens on 127.0.0.1 only, but that alone doesn't keep web pages out. A page can point its own domain at
 * 127.0.0.1 (DNS rebinding); the browser then treats the console as that page's own site, so the page can read the
 * console's pages and its forms pass {@link SameOriginGuard}. Its requests still name the page's domain in the
 * {@code Host} header, so the console answers only requests addressed to a loopback name and refuses the rest with 403.
 */
public class LoopbackHostGuard implements HandlerInterceptor {

    private static final Set<String> LOOPBACK_NAMES = Set.of("localhost", "127.0.0.1", "[::1]", "::1");

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler)
            throws IOException {
        if (LOOPBACK_NAMES.contains(request.getServerName().toLowerCase(Locale.ROOT))) {
            return true;
        }
        response.sendError(HttpServletResponse.SC_FORBIDDEN, "request for another host refused");
        return false;
    }
}
