package com.matthewuhlar.iotsentinel.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

@ConfigurationProperties(prefix = "app.security")
public class AppSecurityProperties {

    private String allowedSubnet = "192.168.1.0/24";
    private String agentApiToken = "replace-with-local-dev-token";
    private String jwtSecret = "local-dev-only-jwt-secret-change-me-at-least-32-chars";
    private long jwtExpirationMinutes = 480;
    private List<String> corsAllowedOrigins = List.of("http://localhost:5173", "http://localhost:3000");
    private LocalUsers localUsers = new LocalUsers();

    public String getAllowedSubnet() {
        return allowedSubnet;
    }

    public void setAllowedSubnet(String allowedSubnet) {
        this.allowedSubnet = allowedSubnet;
    }

    public String getAgentApiToken() {
        return agentApiToken;
    }

    public void setAgentApiToken(String agentApiToken) {
        this.agentApiToken = agentApiToken;
    }

    public String getJwtSecret() {
        return jwtSecret;
    }

    public void setJwtSecret(String jwtSecret) {
        this.jwtSecret = jwtSecret;
    }

    public long getJwtExpirationMinutes() {
        return jwtExpirationMinutes;
    }

    public void setJwtExpirationMinutes(long jwtExpirationMinutes) {
        this.jwtExpirationMinutes = jwtExpirationMinutes;
    }

    public List<String> getCorsAllowedOrigins() {
        return corsAllowedOrigins;
    }

    public void setCorsAllowedOrigins(List<String> corsAllowedOrigins) {
        this.corsAllowedOrigins = corsAllowedOrigins;
    }

    public LocalUsers getLocalUsers() {
        return localUsers;
    }

    public void setLocalUsers(LocalUsers localUsers) {
        this.localUsers = localUsers;
    }

    public static class LocalUsers {
        private String adminUsername = "admin";
        private String adminPassword = "admin-local-dev";
        private String viewerUsername = "viewer";
        private String viewerPassword = "viewer-local-dev";

        public String getAdminUsername() {
            return adminUsername;
        }

        public void setAdminUsername(String adminUsername) {
            this.adminUsername = adminUsername;
        }

        public String getAdminPassword() {
            return adminPassword;
        }

        public void setAdminPassword(String adminPassword) {
            this.adminPassword = adminPassword;
        }

        public String getViewerUsername() {
            return viewerUsername;
        }

        public void setViewerUsername(String viewerUsername) {
            this.viewerUsername = viewerUsername;
        }

        public String getViewerPassword() {
            return viewerPassword;
        }

        public void setViewerPassword(String viewerPassword) {
            this.viewerPassword = viewerPassword;
        }
    }
}
