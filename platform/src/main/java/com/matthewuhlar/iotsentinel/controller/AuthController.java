package com.matthewuhlar.iotsentinel.controller;

import com.matthewuhlar.iotsentinel.config.AppSecurityProperties;
import com.matthewuhlar.iotsentinel.dto.AuthDtos.AuthConfigResponse;
import com.matthewuhlar.iotsentinel.dto.AuthDtos.LoginRequest;
import com.matthewuhlar.iotsentinel.dto.AuthDtos.LoginResponse;
import com.matthewuhlar.iotsentinel.dto.AuthDtos.UserProfileResponse;
import com.matthewuhlar.iotsentinel.security.JwtService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final AppSecurityProperties properties;

    public AuthController(
            AuthenticationManager authenticationManager,
            JwtService jwtService,
            AppSecurityProperties properties
    ) {
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.properties = properties;
    }

    @GetMapping("/config")
    public AuthConfigResponse authConfig() {
        return new AuthConfigResponse(
                properties.isEntraMode() ? "entra" : "local",
                properties.isEntraMode() ? properties.getEntraTenantId() : "",
                properties.isEntraMode() ? properties.getEntraClientId() : "",
                properties.isEntraMode() ? properties.getEntraApiScope() : ""
        );
    }

    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest request) {
        if (properties.isEntraMode()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Local password login is disabled when Entra ID authentication is enabled."
            );
        }
        Authentication auth = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.username(), request.password())
        );
        String role = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .findFirst()
                .orElse("ROLE_VIEWER")
                .replaceFirst("^ROLE_", "");
        String token = jwtService.generateToken(auth.getName(), role);
        return new LoginResponse(token, auth.getName(), role);
    }

    @GetMapping("/me")
    public UserProfileResponse me(Authentication authentication) {
        String role = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .findFirst()
                .orElse("ROLE_VIEWER")
                .replaceFirst("^ROLE_", "");
        return new UserProfileResponse(authentication.getName(), role);
    }
}
