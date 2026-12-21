package com.matthewuhlar.iotsentinel.dto;

import jakarta.validation.constraints.NotBlank;

public final class AuthDtos {

    private AuthDtos() {}

    public record LoginRequest(
            @NotBlank String username,
            @NotBlank String password
    ) {}

    public record LoginResponse(
            String token,
            String username,
            String role
    ) {}

    public record UserProfileResponse(
            String username,
            String role
    ) {}

    public record AuthConfigResponse(
            String authMode,
            String entraTenantId,
            String entraClientId,
            String entraApiScope
    ) {}
}
