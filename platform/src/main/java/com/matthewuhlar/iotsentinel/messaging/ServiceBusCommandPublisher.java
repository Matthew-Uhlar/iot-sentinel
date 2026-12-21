package com.matthewuhlar.iotsentinel.messaging;

import com.azure.core.amqp.AmqpTransportType;
import com.azure.identity.DefaultAzureCredentialBuilder;
import com.azure.messaging.servicebus.ServiceBusClientBuilder;
import com.azure.messaging.servicebus.ServiceBusMessage;
import com.azure.messaging.servicebus.ServiceBusSenderClient;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.matthewuhlar.iotsentinel.config.ServiceBusProperties;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * Publishes human-approved commands to the Azure Service Bus "commands" queue
 * for consumption by the home agent (used by Phase 7 approval-gated isolation).
 */
@Component
@ConditionalOnProperty(name = "app.servicebus.enabled", havingValue = "true")
public class ServiceBusCommandPublisher {

    private final ServiceBusProperties properties;
    private final ObjectMapper objectMapper;
    private ServiceBusSenderClient sender;

    public ServiceBusCommandPublisher(ServiceBusProperties properties, ObjectMapper objectMapper) {
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    @PostConstruct
    public void init() {
        ServiceBusClientBuilder builder = new ServiceBusClientBuilder()
                .transportType(AmqpTransportType.AMQP_WEB_SOCKETS);
        if (properties.getFullyQualifiedNamespace() != null && !properties.getFullyQualifiedNamespace().isBlank()) {
            builder.fullyQualifiedNamespace(properties.getFullyQualifiedNamespace())
                    .credential(new DefaultAzureCredentialBuilder().build());
        } else {
            builder.connectionString(properties.getConnectionString());
        }
        this.sender = builder.sender()
                .queueName(properties.getCommandQueueName())
                .buildClient();
    }

    public void publishCommand(String commandId, Map<String, Object> payload) {
        try {
            String json = objectMapper.writeValueAsString(payload);
            ServiceBusMessage message = new ServiceBusMessage(json);
            message.setMessageId(commandId);
            message.setContentType("application/json");
            sender.sendMessage(message);
        } catch (JsonProcessingException ex) {
            throw new IllegalStateException("Failed to serialize command payload.", ex);
        }
    }

    @PreDestroy
    public void close() {
        if (sender != null) {
            sender.close();
        }
    }
}
