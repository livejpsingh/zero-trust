package com.zerotrust.gateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class ApiGatewayApplication {

    public static void main(String[] args) {
        System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519,secp256r1");
        SpringApplication.run(ApiGatewayApplication.class, args);
    }
}
