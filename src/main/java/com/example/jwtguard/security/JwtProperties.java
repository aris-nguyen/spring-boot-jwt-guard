package com.example.jwtguard.security;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Binds the app.jwt.* settings from application.yml. */
@ConfigurationProperties("app.jwt")
public record JwtProperties(String secret, Duration expiration) {
}
