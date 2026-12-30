package com.example.jwtguard.auth;

/** expiresIn is in seconds. */
public record LoginResponse(String accessToken, String tokenType, long expiresIn) {
}
