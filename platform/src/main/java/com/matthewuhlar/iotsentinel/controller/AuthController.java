package com.matthewuhlar.iotsentinel.controller;

import com.matthewuhlar.iotsentinel.dto.AuthDtos.LoginRequest;
import com.matthewuhlar.iotsentinel.dto.AuthDtos.LoginResponse;
import com.matthewuhlar.iotsentinel.dto.AuthDtos.UserProfileResponse;
import com.matthewuhlar.iotsentinel.security.JwtService;
import jakarta.validation.Valid;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;

    public AuthController(AuthenticationManager authenticationManager, JwtService jwtService) {
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
    }

    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest request) {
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
