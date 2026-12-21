package com.matthewuhlar.iotsentinel;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class IoTSentinelApplication {

    public static void main(String[] args) {
        SpringApplication.run(IoTSentinelApplication.class, args);
    }
}
