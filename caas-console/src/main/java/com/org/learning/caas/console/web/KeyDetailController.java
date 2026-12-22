package com.org.learning.caas.console.web;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;
import java.util.function.Supplier;

import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.org.learning.caas.console.client.CaasServerClient;
import com.org.learning.caas.console.client.CaasServerException;
import com.org.learning.caas.console.client.model.KeyView;

/**
 * One key: its detail page, rotation, and disable / enable. Each action redirects to a key page (Post/Redirect/Get),
 * where the outcome shows as the flash attribute {@code message}, or {@code error} with the server's refusal. An alias
 * is 17 digits ({@code yyyyMMddHHmmssSSS}); any other path is not found, so it never reaches the server or a redirect.
 */
@Controller
@RequestMapping("/apps/{id}/keys/{alias:[0-9]{17}}")
public class KeyDetailController {

    private final CaasServerClient caas;
    private final DateFormats dates;
    private final KeyLabels labels;

    public KeyDetailController(CaasServerClient caas, DateFormats dates, KeyLabels labels) {
        this.caas = caas;
        this.dates = dates;
        this.labels = labels;
    }

    @GetMapping
    public String detail(@PathVariable UUID id, @PathVariable String alias, Model model) {
        model.addAttribute("key", keyOf(id, alias));
        model.addAttribute("app", caas.getApplication(id));
        model.addAttribute("applications", caas.listApplications());
        return "key-detail";
    }

    /** The confirmation page, which spells out what rotating does to this alias. */
    @GetMapping("/rotate")
    public String confirmRotation(@PathVariable UUID id, @PathVariable String alias, Model model) {
        model.addAttribute("key", keyOf(id, alias));
        model.addAttribute("app", caas.getApplication(id));
        model.addAttribute("validities", NewKeyForm.VALIDITY_YEARS);
        return "key-rotate";
    }

    /**
     * Without a validity the new key gets the old key's, as the server would give it. The old key works through the
     * whole of {@code oldKeyLastDay}; without one, or on the day it expires anyway, it keeps its own expiry.
     */
    @PostMapping("/rotate")
    public String rotate(@PathVariable UUID id, @PathVariable String alias,
            @RequestParam(required = false) Integer validityYears,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate oldKeyLastDay,
            RedirectAttributes redirect) {
        try {
            KeyView old = keyOf(id, alias);
            Instant earlierEnd = oldKeyLastDay == null || oldKeyLastDay.equals(dates.dateOf(old.expiresAt()))
                    ? null : dates.endOf(oldKeyLastDay);
            KeyView fresh = caas.rotateKey(alias, validityYears == null ? old.validityYears() : validityYears,
                    earlierEnd);
            redirect.addFlashAttribute("message", "Rotated. New alias " + fresh.alias() + " is Active; " + alias
                    + " " + labels.graceUse(old) + " only until "
                    + dates.day(earlierEnd == null ? old.expiresAt() : earlierEnd) + ".");
            return "redirect:" + keyPage(id, fresh.alias());
        } catch (CaasServerException e) {
            redirect.addFlashAttribute("error", e.detail());
            return "redirect:" + keyPage(id, alias);
        }
    }

    @PostMapping("/disable")
    public String disable(@PathVariable UUID id, @PathVariable String alias, RedirectAttributes redirect) {
        return change(id, alias, redirect, () -> {
            caas.disableKey(alias);
            return "Key " + alias + " disabled. It refuses every operation until it is enabled.";
        });
    }

    @PostMapping("/enable")
    public String enable(@PathVariable UUID id, @PathVariable String alias, RedirectAttributes redirect) {
        return change(id, alias, redirect,
                () -> "Key " + alias + " enabled. Its status is now " + labels.status(caas.enableKey(alias)) + ".");
    }

    private String change(UUID id, String alias, RedirectAttributes redirect, Supplier<String> action) {
        try {
            keyOf(id, alias);
            redirect.addFlashAttribute("message", action.get());
        } catch (CaasServerException e) {
            redirect.addFlashAttribute("error", e.detail());
        }
        return "redirect:" + keyPage(id, alias);
    }

    /**
     * The admin API finds a key of any application. A page under one application shows and changes only that
     * application's keys, so another application's key is answered as not found.
     */
    private KeyView keyOf(UUID appId, String alias) {
        KeyView key = caas.getKey(alias);
        if (!appId.equals(key.applicationId())) {
            throw new CaasServerException(HttpStatus.NOT_FOUND.value(), "KEY_NOT_FOUND",
                    "key " + alias + " is not a key of this application");
        }
        return key;
    }

    private static String keyPage(UUID id, String alias) {
        return "/apps/" + id + "/keys/" + alias;
    }
}
