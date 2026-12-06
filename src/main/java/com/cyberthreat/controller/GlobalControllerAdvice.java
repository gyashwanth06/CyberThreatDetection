package com.cyberthreat.controller;

import com.cyberthreat.entity.User;
import com.cyberthreat.repository.AlertRepository;
import com.cyberthreat.repository.UserRepository;
import com.cyberthreat.service.ModelService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.security.Principal;

/** Adds common attributes (current user, alert badge) to every page and turns errors into friendly messages. */
@ControllerAdvice(basePackages = "com.cyberthreat.controller")
public class GlobalControllerAdvice {

    private final UserRepository users;
    private final AlertRepository alerts;
    private final ModelService models;

    public GlobalControllerAdvice(UserRepository users, AlertRepository alerts, ModelService models) {
        this.users = users;
        this.alerts = alerts;
        this.models = models;
    }

    @ModelAttribute
    public void common(Model model, Principal principal, HttpServletRequest request) {
        model.addAttribute("currentPath", request.getRequestURI());
        if (principal == null) return;
        users.findByUsername(principal.getName()).ifPresent(u -> {
            model.addAttribute("me", u);
            model.addAttribute("openAlerts", alerts.countByOwnerAndAcknowledgedFalse(u));
        });
        model.addAttribute("activeModel", models.activeModel().orElse(null));
    }

    @ExceptionHandler({IllegalArgumentException.class, IllegalStateException.class})
    public String handle(RuntimeException e, HttpServletRequest request, RedirectAttributes ra) {
        ra.addFlashAttribute("error", e.getMessage());
        String referer = request.getHeader("Referer");
        return "redirect:" + (referer != null && !referer.contains("/login") ? referer : "/dashboard");
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public String tooLarge(RedirectAttributes ra) {
        ra.addFlashAttribute("error", "File is too large. Maximum upload size is 20 MB.");
        return "redirect:/logs/upload";
    }

    static User current(UserRepository users, Principal p) {
        return users.findByUsername(p.getName()).orElseThrow();
    }
}
