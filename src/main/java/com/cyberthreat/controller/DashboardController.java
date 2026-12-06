package com.cyberthreat.controller;

import com.cyberthreat.repository.UserRepository;
import com.cyberthreat.service.DashboardService;
import com.cyberthreat.service.ModelService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

import java.security.Principal;

@Controller
public class DashboardController {

    private final UserRepository users;
    private final DashboardService dashboard;
    private final ModelService models;

    public DashboardController(UserRepository users, DashboardService dashboard, ModelService models) {
        this.users = users;
        this.dashboard = dashboard;
        this.models = models;
    }

    @GetMapping("/dashboard")
    public String dashboard(Model model, Principal principal) {
        model.addAttribute("stats", dashboard.stats(GlobalControllerAdvice.current(users, principal)));
        return "dashboard";
    }

    @GetMapping("/about")
    public String about(Model model) {
        model.addAttribute("activeReport", models.activeModel().map(models::report).orElse(null));
        return "about";
    }
}
