package com.cyberthreat.service;

import com.cyberthreat.entity.User;
import com.cyberthreat.repository.UserRepository;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/** Registration, login (via Spring Security) and current-user lookup. */
@Service
public class UserService implements UserDetailsService {

    private final UserRepository users;
    private final PasswordEncoder encoder;

    public UserService(UserRepository users, PasswordEncoder encoder) {
        this.users = users;
        this.encoder = encoder;
    }

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User u = users.findByUsername(username.trim())
                .orElseThrow(() -> new UsernameNotFoundException("User not found: " + username));
        return org.springframework.security.core.userdetails.User.withUsername(u.getUsername())
                .password(u.getPassword()).roles(u.getRole()).build();
    }

    public User register(String username, String fullName, String email, String rawPassword, String role) {
        String name = username.trim().toLowerCase();
        if (users.existsByUsername(name)) throw new IllegalArgumentException("Username '" + name + "' is already taken");
        User u = new User();
        u.setUsername(name);
        u.setFullName(fullName.trim());
        u.setEmail(email.trim());
        u.setPassword(encoder.encode(rawPassword));
        u.setRole(role);
        return users.save(u);
    }

    public User find(String username) {
        return users.findByUsername(username).orElseThrow(() -> new IllegalStateException("Unknown user " + username));
    }

    public boolean exists(String username) {
        return users.existsByUsername(username);
    }
}
