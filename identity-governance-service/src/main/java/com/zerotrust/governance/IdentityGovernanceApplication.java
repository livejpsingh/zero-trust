package com.zerotrust.governance;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class IdentityGovernanceApplication {

    public static void main(String[] args) {
        SpringApplication.run(IdentityGovernanceApplication.class, args);
    }
}
