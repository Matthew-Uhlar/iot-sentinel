package com.matthewuhlar.iotsentinel.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "app.servicebus")
public class ServiceBusProperties {

    private boolean enabled = false;
    private String connectionString = "";
    private String fullyQualifiedNamespace = "";
    private String scanQueueName = "scan-reports";
    private String commandQueueName = "commands";

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public String getConnectionString() { return connectionString; }
    public void setConnectionString(String connectionString) { this.connectionString = connectionString; }
    public String getFullyQualifiedNamespace() { return fullyQualifiedNamespace; }
    public void setFullyQualifiedNamespace(String fullyQualifiedNamespace) { this.fullyQualifiedNamespace = fullyQualifiedNamespace; }
    public String getScanQueueName() { return scanQueueName; }
    public void setScanQueueName(String scanQueueName) { this.scanQueueName = scanQueueName; }
    public String getCommandQueueName() { return commandQueueName; }
    public void setCommandQueueName(String commandQueueName) { this.commandQueueName = commandQueueName; }
}
