package com.zerotrust.domain.config;

import org.openziti.Ziti;
import org.openziti.ZitiContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Optional OpenZiti dark-service overlay configuration.
 * When zerotrust.openziti.enabled=true, binds protected-domain-service
 * to an OpenZiti zero-trust overlay identity with zero open inbound ports.
 */
@Configuration
@ConditionalOnProperty(name = "zerotrust.openziti.enabled", havingValue = "true")
public class OpenZitiConfig {

    private static final Logger log = LoggerFactory.getLogger(OpenZitiConfig.class);

    @Bean(destroyMethod = "destroy")
    public ZitiContext zitiContext(
            @Value("${zerotrust.openziti.identity-file}") String identityFile,
            @Value("${zerotrust.openziti.service-name}") String serviceName
    ) {
        log.info("Initializing OpenZiti dark-service overlay '{}' using {}", serviceName, identityFile);
        return Ziti.newContext(identityFile, new char[0]);
    }
}
