package com.cyberthreat.controller;

import com.cyberthreat.service.UserService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.security.Principal;

@Controller
public class AuthController {

    private final UserService users;

    public AuthController(UserService users) {
        this.users = users;
    }

    @GetMapping("/")
    public String home() {
        return "redirect:/dashboard";
    }

    @GetMapping("/login")
    public String login(Principal principal) {
        return principal != null ? "redirect:/dashboard" : "auth/login";
    }

    @GetMapping("/register")
    public String registerForm() {
        return "auth/register";
    }

    @PostMapping("/register")
    public String register(@RequestParam String fullName, @RequestParam String username, @RequestParam String email,
                           @RequestParam String password, @RequestParam String confirmPassword,
                           Model model, RedirectAttributes ra) {
        String error = null;
        if (fullName.isBlank() || username.isBlank() || email.isBlank()) error = "All fields are required";
        else if (!username.matches("[A-Za-z0-9_.]{3,30}"))
            error = "Username must be 3-30 characters (letters, digits, _ or .)";
        else if (!email.matches("^[\\w.+-]+@[\\w-]+(\\.[\\w-]+)+$")) error = "Please enter a valid email address";
        else if (password.length() < 6) error = "Password must be at least 6 characters";
        else if (!password.equals(confirmPassword)) error = "Passwords do not match";
        if (error == null) {
            try {
                users.register(username, fullName, email, password, "USER");
            } catch (IllegalArgumentException e) {
                error = e.getMessage();
            }
        }
        if (error != null) {
            model.addAttribute("error", error);
            model.addAttribute("fullName", fullName);
            model.addAttribute("username", username);
            model.addAttribute("email", email);
            return "auth/register";
        }
        ra.addFlashAttribute("registered", true);
        return "redirect:/login?registered";
    }
}
