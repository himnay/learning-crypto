package com.org.learning.caas.console.web;

import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.util.StringUtils;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.org.learning.caas.console.client.CaasServerClient;
import com.org.learning.caas.console.client.CaasServerException;
import com.org.learning.caas.console.client.model.KeyView;

import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;

/** An application's Key inventory tab, and Request new key. */
@Controller
@RequestMapping("/apps/{id}/keys")
public class KeyInventoryController {

    static final List<String> STATUSES = List.of("ACTIVE", "GRACE", "EXPIRED", "DISABLED");

    private final CaasServerClient caas;

    public KeyInventoryController(CaasServerClient caas) {
        this.caas = caas;
    }

    /**
     * The server applies the filters and sorts the keys, most recently changed first. The page also remembers
     * the application, so the console's home page comes back to it.
     */
    @GetMapping
    public String inventory(@PathVariable UUID id, @RequestParam(required = false) String environment,
            @RequestParam(required = false) String status, @RequestParam(required = false) String profile,
            Model model, HttpServletResponse response) {
        model.addAttribute("app", caas.getApplication(id));
        HomeController.remember(id, response);
        model.addAttribute("applications", caas.listApplications());
        model.addAttribute("keys", caas.listKeys(id, environment, status, profile));
        model.addAttribute("environments", NewKeyForm.ENVIRONMENTS);
        model.addAttribute("statuses", STATUSES);
        model.addAttribute("profiles", NewKeyForm.PROFILES);
        model.addAttribute("selectedEnvironment", environment);
        model.addAttribute("selectedStatus", status);
        model.addAttribute("selectedProfile", profile);
        model.addAttribute("filtering", Stream.of(environment, status, profile).anyMatch(StringUtils::hasText));
        return "app-keys";
    }

    @GetMapping("/new")
    public String newKey(@PathVariable UUID id, Model model) {
        model.addAttribute("form", NewKeyForm.blank());
        return newKeyPage(id, model);
    }

    /** A form the server refuses (a validity it doesn't offer, say) comes back with the server's message. */
    @PostMapping
    public String create(@PathVariable UUID id, @Valid @ModelAttribute("form") NewKeyForm form, BindingResult errors,
            Model model, RedirectAttributes redirect) {
        if (errors.hasErrors()) {
            return newKeyPage(id, model);
        }
        try {
            KeyView key = caas.createKey(id, form.profile(), form.environment(), form.validityYears(),
                    form.descriptionOrNull());
            redirect.addFlashAttribute("message", "Key " + key.alias() + " created.");
            return "redirect:/apps/" + id + "/keys";
        } catch (CaasServerException e) {
            model.addAttribute("serverError", e.detail());
            return newKeyPage(id, model);
        }
    }

    private String newKeyPage(UUID id, Model model) {
        model.addAttribute("app", caas.getApplication(id));
        model.addAttribute("profiles", NewKeyForm.PROFILES);
        model.addAttribute("environments", NewKeyForm.ENVIRONMENTS);
        model.addAttribute("validities", NewKeyForm.VALIDITY_YEARS);
        return "key-new";
    }
}
