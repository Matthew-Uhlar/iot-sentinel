package com.matthewuhlar.iotsentinel.security;

import com.matthewuhlar.iotsentinel.config.AppSecurityProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory per-client-IP sliding-window rate limiter protecting login, scan upload
 * and AI investigation endpoints against brute-force and denial-of-wallet abuse.
 */
@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private static final long WINDOW_MILLIS = 60_000L;
    private static final int MAX_TRACKED_BUCKETS = 2_048;

    private final AppSecurityProperties properties;
    private final ConcurrentHashMap<String, Deque<Long>> buckets = new ConcurrentHashMap<>();

    public RateLimitFilter(AppSecurityProperties properties) {
        this.properties = properties;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        AppSecurityProperties.RateLimit cfg = properties.getRateLimit();
        if (!cfg.isEnabled() || !"POST".equalsIgnoreCase(request.getMethod())) {
            filterChain.doFilter(request, response);
            return;
        }

        String path = request.getRequestURI();
        String bucketName;
        int limit;
        if ("/api/auth/login".equals(path)) {
            bucketName = "login";
            limit = cfg.getLoginPerMinute();
        } else if ("/api/scans".equals(path)) {
            bucketName = "scans";
            limit = cfg.getScanUploadPerMinute();
        } else if (path != null && path.startsWith("/api/agent/")) {
            bucketName = "agent";
            limit = cfg.getAgentPerMinute();
        } else {
            filterChain.doFilter(request, response);
            return;
        }

        String clientKey = bucketName + ":" + resolveClientIp(request);
        if (!tryAcquire(clientKey, limit)) {
            response.setStatus(429);
            response.setHeader("Retry-After", "60");
            response.setContentType("application/json");
            response.getWriter().write(
                    "{\"error\":\"TooManyRequests\","
                            + "\"message\":\"Rate limit exceeded for " + bucketName + ". Try again in 60 seconds.\","
                            + "\"timestamp\":\"" + Instant.now() + "\"}"
            );
            return;
        }

        filterChain.doFilter(request, response);
    }

    private boolean tryAcquire(String key, int maxPerMinute) {
        if (maxPerMinute <= 0) {
            return true;
        }
        if (buckets.size() > MAX_TRACKED_BUCKETS) {
            buckets.clear();
        }
        long now = System.currentTimeMillis();
        long cutoff = now - WINDOW_MILLIS;
        Deque<Long> timestamps = buckets.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (timestamps) {
            while (!timestamps.isEmpty() && timestamps.peekFirst() < cutoff) {
                timestamps.pollFirst();
            }
            if (timestamps.size() >= maxPerMinute) {
                return false;
            }
            timestamps.addLast(now);
            return true;
        }
    }

    private String resolveClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            int comma = forwarded.indexOf(',');
            return (comma > 0 ? forwarded.substring(0, comma) : forwarded).trim();
        }
        String remote = request.getRemoteAddr();
        return remote != null ? remote : "unknown";
    }
}
