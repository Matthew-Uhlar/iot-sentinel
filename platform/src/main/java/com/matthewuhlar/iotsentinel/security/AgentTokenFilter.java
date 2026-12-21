package com.matthewuhlar.iotsentinel.security;

import com.matthewuhlar.iotsentinel.config.AppSecurityProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

/**
 * Authenticates home-agent scan uploads using a constant-time comparison on X-Agent-Token.
 */
@Component
public class AgentTokenFilter extends OncePerRequestFilter {

    public static final String AGENT_TOKEN_HEADER = "X-Agent-Token";

    private final byte[] expectedTokenBytes;

    public AgentTokenFilter(AppSecurityProperties properties) {
        this.expectedTokenBytes = properties.getAgentApiToken().getBytes(StandardCharsets.UTF_8);
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String provided = request.getHeader(AGENT_TOKEN_HEADER);
        if (provided != null
                && !provided.isBlank()
                && SecurityContextHolder.getContext().getAuthentication() == null) {
            byte[] providedBytes = provided.trim().getBytes(StandardCharsets.UTF_8);
            if (expectedTokenBytes.length > 0 && MessageDigest.isEqual(expectedTokenBytes, providedBytes)) {
                UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                        "home-agent",
                        null,
                        List.of(new SimpleGrantedAuthority("ROLE_AGENT"))
                );
                SecurityContextHolder.getContext().setAuthentication(auth);
            }
        }
        filterChain.doFilter(request, response);
    }
}
