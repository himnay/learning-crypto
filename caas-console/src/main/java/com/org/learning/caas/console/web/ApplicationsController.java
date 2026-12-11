package com.org.learning.caas.console.web;

import java.util.UUID;

import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import com.org.learning.caas.console.client.CaasServerClient;
import com.org.learning.caas.console.client.CaasServerException;
import com.org.learning.caas.console.client.model.RegisteredApp;
import com.org.learning.caas.console.config.ConsoleProperties;

import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;

/** The applications list, registration, and an application's Details tab. */
@Controller
public class ApplicationsController {

    private final CaasServerClient caas;
    private final ConsoleProperties properties;

    public ApplicationsController(CaasServerClient caas, ConsoleProperties properties) {
        this.caas = caas;
        this.properties = properties;
    }

    @GetMapping("/apps")
    public String applications(Model model) {
        model.addAttribute("apps", caas.listApplications());
        return "apps";
    }

    @GetMapping("/apps/new")
    public String newApplication(Model model) {
        model.addAttribute("form", new RegisterAppForm(null, null, null));
        return "app-new";
    }

    /** A form the server refuses (a duplicate name, say) comes back with the server's message. */
    @PostMapping("/apps")
    public String register(@Valid @ModelAttribute("form") RegisterAppForm form, BindingResult errors, Model model,
            RedirectAttributes redirect) {
        if (errors.hasErrors()) {
            return "app-new";
        }
        try {
            RegisteredApp app = caas.registerApplication(form.name().strip(), form.owner().strip(),
                    form.descriptionOrNull());
            redirect.addFlashAttribute("registered", app);
            return "redirect:/apps/" + app.id() + "/created";
        } catch (CaasServerException e) {
            model.addAttribute("serverError", e.detail());
            return "app-new";
        }
    }

    /**
     * Shows the new API key. It travels as a flash attribute, which survives exactly one redirect, so reloading the
     * page leads to the Details tab instead of showing the key again. The browser is told not to store the page.
     */
    @GetMapping("/apps/{id}/created")
    public String created(@PathVariable UUID id, Model model, HttpServletResponse response) {
        if (!model.containsAttribute("registered")) {
            return "redirect:/apps/" + id + "/details";
        }
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        return "app-created";
    }

    /** An application opens on its Key inventory tab. */
    @GetMapping("/apps/{id}")
    public String application(@PathVariable UUID id) {
        return "redirect:/apps/" + id + "/keys";
    }

    @GetMapping("/apps/{id}/details")
    public String details(@PathVariable UUID id, Model model) {
        model.addAttribute("app", caas.getApplication(id));
        model.addAttribute("applications", caas.listApplications());
        model.addAttribute("serverBaseUrl", properties.serverBaseUrl().replaceAll("/+$", ""));
        return "app-details";
    }
}
