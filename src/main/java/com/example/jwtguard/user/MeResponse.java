package com.example.jwtguard.user;

/** Return a dedicated DTO instead of the User entity, so passwordHash never leaks. */
public record MeResponse(Long id, String username, Role role) {
}
