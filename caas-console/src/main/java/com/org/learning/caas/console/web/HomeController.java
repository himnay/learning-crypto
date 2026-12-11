package com.org.learning.caas.console.web;

import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;

import com.org.learning.caas.console.client.CaasServerClient;
import com.org.learning.caas.console.client.model.AppSummary;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;

/**
 * The console opens on a Key inventory: that of the application whose inventory was opened last, which a cookie
 * remembers, or else that of the newest application. With no applications yet, it asks for one first.
 */
@Controller
public class HomeController {

    /** Holds the id of the application whose Key inventory was opened last, and nothing else. */
    static final String CURRENT_APP_COOKIE = "caas-app";

    private static final Duration REMEMBERED_FOR = Duration.ofDays(365);

    private final CaasServerClient caas;

    public HomeController(CaasServerClient caas) {
        this.caas = caas;
    }

    /** A cookie that names no application the server lists, or isn't an id at all, is ignored. */
    @GetMapping("/")
    public String home(@CookieValue(name = CURRENT_APP_COOKIE, required = false) String lastOpened) {
        List<AppSummary> apps = caas.listApplications();
        return apps.stream()
                .filter(app -> app.id().toString().equals(lastOpened))
                .findFirst()
                .or(() -> apps.stream().max(Comparator.comparing(AppSummary::createdAt)))
                .map(app -> "redirect:/apps/" + app.id() + "/keys")
                .orElse("no-apps");
    }

    /** Called by the Key inventory page. The cookie covers every path, so the home page receives it too. */
    static void remember(UUID appId, HttpServletResponse response) {
        Cookie cookie = new Cookie(CURRENT_APP_COOKIE, appId.toString());
        cookie.setPath("/");
        cookie.setHttpOnly(true);
        cookie.setAttribute("SameSite", "Lax");
        cookie.setMaxAge((int) REMEMBERED_FOR.toSeconds());
        response.addCookie(cookie);
    }
}
