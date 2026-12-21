package com.matthewuhlar.iotsentinel.messaging;

import com.azure.core.amqp.AmqpTransportType;
import com.azure.identity.DefaultAzureCredentialBuilder;
import com.azure.messaging.servicebus.ServiceBusClientBuilder;
import com.azure.messaging.servicebus.ServiceBusProcessorClient;
import com.azure.messaging.servicebus.ServiceBusReceivedMessageContext;
import com.azure.messaging.servicebus.models.DeadLetterOptions;
import com.matthewuhlar.iotsentinel.config.ServiceBusProperties;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Consumes scan reports from Azure Service Bus queue "scan-reports" using
 * Managed Identity (preferred) or a Key Vault connection string.
 * Uses manual settlement so messages are completed only after PostgreSQL commit
 * and dead-lettered immediately when invalid or outside ALLOWED_SUBNET.
 */
@Component
@ConditionalOnProperty(name = "app.servicebus.enabled", havingValue = "true")
public class ServiceBusScanConsumer {

    private static final Logger log = LoggerFactory.getLogger(ServiceBusScanConsumer.class);

    private final ServiceBusProperties properties;
    private final ScanMessageProcessor processor;
    private ServiceBusProcessorClient client;

    public ServiceBusScanConsumer(ServiceBusProperties properties, ScanMessageProcessor processor) {
        this.properties = properties;
        this.processor = processor;
    }

    @PostConstruct
    public void start() {
        ServiceBusClientBuilder builder = new ServiceBusClientBuilder()
                .transportType(AmqpTransportType.AMQP_WEB_SOCKETS);

        if (properties.getFullyQualifiedNamespace() != null && !properties.getFullyQualifiedNamespace().isBlank()) {
            log.info("Starting Azure Service Bus consumer via Managed Identity on {}", properties.getFullyQualifiedNamespace());
            builder.fullyQualifiedNamespace(properties.getFullyQualifiedNamespace())
                    .credential(new DefaultAzureCredentialBuilder().build());
        } else if (properties.getConnectionString() != null && !properties.getConnectionString().isBlank()) {
            log.info("Starting Azure Service Bus consumer via connection string on queue {}", properties.getScanQueueName());
            builder.connectionString(properties.getConnectionString());
        } else {
            throw new IllegalStateException(
                    "app.servicebus.enabled=true requires either fullyQualifiedNamespace (Managed Identity) or connectionString."
            );
        }

        this.client = builder
                .processor()
                .queueName(properties.getScanQueueName())
                .disableAutoComplete()
                .maxConcurrentCalls(2)
                .processMessage(this::handleMessage)
                .processError(err -> log.error(
                        "Service Bus error from entity {}: {}",
                        err.getEntityPath(),
                        err.getException().getMessage()
                ))
                .buildProcessorClient();

        this.client.start();
    }

    private void handleMessage(ServiceBusReceivedMessageContext context) {
        String messageId = context.getMessage().getMessageId();
        String body = context.getMessage().getBody().toString();
        try {
            ScanMessageProcessor.ProcessResult result = processor.process(body, messageId);
            switch (result.outcome()) {
                case COMPLETED, DUPLICATE_COMPLETED -> {
                    context.complete();
                    log.info("Service Bus message {} settled ({}): {}", messageId, result.outcome(), result.description());
                }
                case DEAD_LETTER -> {
                    DeadLetterOptions options = new DeadLetterOptions()
                            .setDeadLetterReason(result.deadLetterReason())
                            .setDeadLetterErrorDescription(result.description());
                    context.deadLetter(options);
                    log.warn("Service Bus message {} dead-lettered ({}): {}", messageId, result.deadLetterReason(), result.description());
                }
            }
        } catch (RuntimeException ex) {
            log.error("Transient error processing Service Bus message {}; abandoning for retry: {}", messageId, ex.getMessage());
            context.abandon();
        }
    }

    @PreDestroy
    public void stop() {
        if (this.client != null) {
            this.client.close();
        }
    }
}
