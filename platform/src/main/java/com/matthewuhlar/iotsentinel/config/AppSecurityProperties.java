package com.matthewuhlar.iotsentinel.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

@ConfigurationProperties(prefix = "app.security")
public class AppSecurityProperties {

    /**
     * Authentication mode: "local" (HS256 JWT for local Docker Compose) or
     * "entra" (Microsoft Entra ID OAuth2 / OIDC with MFA in Azure).
     */
    private String authMode = "local";
    private String entraTenantId = "";
    private String entraClientId = "";
    private String entraApiScope = "";
    private String allowedSubnet = "192.168.1.0/24";
    private String agentApiToken = "replace-with-local-dev-token";
    private String jwtSecret = "local-dev-only-jwt-secret-change-me-at-least-32-chars";
    private long jwtExpirationMinutes = 480;
    private List<String> corsAllowedOrigins = List.of("http://localhost:5173", "http://localhost:3000");
    private LocalUsers localUsers = new LocalUsers();
    private RateLimit rateLimit = new RateLimit();

    public String getAuthMode() { return authMode; }
    public void setAuthMode(String authMode) { this.authMode = authMode; }
    public String getEntraTenantId() { return entraTenantId; }
    public void setEntraTenantId(String entraTenantId) { this.entraTenantId = entraTenantId; }
    public String getEntraClientId() { return entraClientId; }
    public void setEntraClientId(String entraClientId) { this.entraClientId = entraClientId; }
    public String getEntraApiScope() { return entraApiScope; }
    public void setEntraApiScope(String entraApiScope) { this.entraApiScope = entraApiScope; }
    public String getAllowedSubnet() { return allowedSubnet; }
    public void setAllowedSubnet(String allowedSubnet) { this.allowedSubnet = allowedSubnet; }
    public String getAgentApiToken() { return agentApiToken; }
    public void setAgentApiToken(String agentApiToken) { this.agentApiToken = agentApiToken; }
    public String getJwtSecret() { return jwtSecret; }
    public void setJwtSecret(String jwtSecret) { this.jwtSecret = jwtSecret; }
    public long getJwtExpirationMinutes() { return jwtExpirationMinutes; }
    public void setJwtExpirationMinutes(long jwtExpirationMinutes) { this.jwtExpirationMinutes = jwtExpirationMinutes; }
    public List<String> getCorsAllowedOrigins() { return corsAllowedOrigins; }
    public void setCorsAllowedOrigins(List<String> corsAllowedOrigins) { this.corsAllowedOrigins = corsAllowedOrigins; }
    public LocalUsers getLocalUsers() { return localUsers; }
    public void setLocalUsers(LocalUsers localUsers) { this.localUsers = localUsers; }
    public RateLimit getRateLimit() { return rateLimit; }
    public void setRateLimit(RateLimit rateLimit) { this.rateLimit = rateLimit; }

    public boolean isEntraMode() {
        return "entra".equalsIgnoreCase(authMode);
    }

    public static class LocalUsers {
        private String adminUsername = "admin";
        private String adminPassword = "admin-local-dev";
        private String viewerUsername = "viewer";
        private String viewerPassword = "viewer-local-dev";

        public String getAdminUsername() { return adminUsername; }
        public void setAdminUsername(String adminUsername) { this.adminUsername = adminUsername; }
        public String getAdminPassword() { return adminPassword; }
        public void setAdminPassword(String adminPassword) { this.adminPassword = adminPassword; }
        public String getViewerUsername() { return viewerUsername; }
        public void setViewerUsername(String viewerUsername) { this.viewerUsername = viewerUsername; }
        public String getViewerPassword() { return viewerPassword; }
        public void setViewerPassword(String viewerPassword) { this.viewerPassword = viewerPassword; }
    }

    public static class RateLimit {
        private boolean enabled = true;
        private int loginPerMinute = 15;
        private int scanUploadPerMinute = 60;
        private int agentPerMinute = 30;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public int getLoginPerMinute() { return loginPerMinute; }
        public void setLoginPerMinute(int loginPerMinute) { this.loginPerMinute = loginPerMinute; }
        public int getScanUploadPerMinute() { return scanUploadPerMinute; }
        public void setScanUploadPerMinute(int scanUploadPerMinute) { this.scanUploadPerMinute = scanUploadPerMinute; }
        public int getAgentPerMinute() { return agentPerMinute; }
        public void setAgentPerMinute(int agentPerMinute) { this.agentPerMinute = agentPerMinute; }
    }
}
