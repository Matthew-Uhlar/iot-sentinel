package com.matthewuhlar.iotsentinel.security;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

/**
 * Maps Microsoft Entra ID JWT "roles" claims (Admin, Viewer) into Spring Security
 * ROLE_ADMIN / ROLE_VIEWER authorities. Defaults authenticated Entra users with no
 * explicit role claim to ROLE_VIEWER (read-only least privilege).
 */
public class EntraJwtAuthenticationConverter implements Converter<Jwt, AbstractAuthenticationToken> {

    @Override
    public AbstractAuthenticationToken convert(Jwt jwt) {
        Collection<GrantedAuthority> authorities = new ArrayList<>();
        List<String> roles = jwt.getClaimAsStringList("roles");
        if (roles != null) {
            for (String role : roles) {
                if (role == null || role.isBlank()) {
                    continue;
                }
                String upper = role.trim().toUpperCase(Locale.ROOT);
                if ("ADMIN".equals(upper) || "ROLE_ADMIN".equals(upper)) {
                    authorities.add(new SimpleGrantedAuthority("ROLE_ADMIN"));
                } else if ("VIEWER".equals(upper) || "ROLE_VIEWER".equals(upper)) {
                    authorities.add(new SimpleGrantedAuthority("ROLE_VIEWER"));
                }
            }
        }
        if (authorities.isEmpty()) {
            authorities.add(new SimpleGrantedAuthority("ROLE_VIEWER"));
        }

        String principalName = jwt.getClaimAsString("preferred_username");
        if (principalName == null || principalName.isBlank()) {
            principalName = jwt.getSubject();
        }
        return new JwtAuthenticationToken(jwt, authorities, principalName);
    }
}
