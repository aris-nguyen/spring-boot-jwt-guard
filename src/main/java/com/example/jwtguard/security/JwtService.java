package com.example.jwtguard.security;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;

import javax.crypto.SecretKey;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Service;

/** Creates and verifies JWTs. This class knows nothing about HTTP or Spring Security. */
@Service
public class JwtService {

    private final SecretKey key;
    private final Duration expiration;

    public JwtService(JwtProperties properties) {
        // A key shorter than 32 bytes throws here, so the app fails to start.
        this.key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(properties.secret()));
        this.expiration = properties.expiration();
    }

    public String createToken(String username) {
        Instant now = Instant.now();
        // Anyone can read the payload, so never put passwords or sensitive data in it.
        return Jwts.builder()
                .subject(username)
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(expiration)))
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }

    /**
     * Verifies the signature and expiry, then returns the username stored in the token.
     *
     * @throws io.jsonwebtoken.JwtException if the token is invalid, tampered with or expired
     */
    public String verifyAndGetUsername(String token) {
        return Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload()
                .getSubject();
    }

    public Duration getExpiration() {
        return expiration;
    }
}
