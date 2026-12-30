package com.example.jwtguard;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class JwtGuardApplication {

    public static void main(String[] args) {
        SpringApplication.run(JwtGuardApplication.class, args);
    }
}
