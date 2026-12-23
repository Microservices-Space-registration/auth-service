package com.proyecto.auth.service;

import com.proyecto.auth.domain.User;
import io.jsonwebtoken.Jwts;
import java.security.PrivateKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

/** Firma el access token con RS256 (RN-AUTH-09): sub = userId, email y role. */
public class JwtIssuer {

    private final PrivateKey privateKey;
    private final Clock clock;
    private final Duration ttl;

    public JwtIssuer(PrivateKey privateKey, Clock clock, Duration ttl) {
        this.privateKey = privateKey;
        this.clock = clock;
        this.ttl = ttl;
    }

    public String issue(User user) {
        Instant now = clock.instant();
        return Jwts.builder()
                .subject(user.getId().toString())
                .claim("email", user.getEmail())
                .claim("role", user.getRole().name())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plus(ttl)))
                .signWith(privateKey, Jwts.SIG.RS256)
                .compact();
    }

    public long ttlSeconds() {
        return ttl.toSeconds();
    }
}
