package com.matthewuhlar.iotsentinel.security;

import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;

class EntraJwtAuthenticationConverterTest {

    private final EntraJwtAuthenticationConverter converter = new EntraJwtAuthenticationConverter();

    @Test
    void mapsEntraAdminRoleAndPreferredUsername() {
        Jwt jwt = new Jwt(
                "tok",
                Instant.now(),
                Instant.now().plusSeconds(300),
                Map.of("alg", "RS256"),
                Map.of(
                        "sub", "oid-123",
                        "preferred_username", "user@example.com",
                        "roles", List.of("Admin")
                )
        );

        AbstractAuthenticationToken auth = converter.convert(jwt);
        Set<String> roles = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet());

        assertEquals("user@example.com", auth.getName());
        assertEquals(Set.of("ROLE_ADMIN"), roles);
    }

    @Test
    void defaultsAuthenticatedUserWithoutRoleClaimToLeastPrivilegeViewer() {
        Jwt jwt = new Jwt(
                "tok",
                Instant.now(),
                Instant.now().plusSeconds(300),
                Map.of("alg", "RS256"),
                Map.of("sub", "oid-456")
        );

        AbstractAuthenticationToken auth = converter.convert(jwt);
        Set<String> roles = auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet());

        assertEquals("oid-456", auth.getName());
        assertEquals(Set.of("ROLE_VIEWER"), roles);
    }
}
