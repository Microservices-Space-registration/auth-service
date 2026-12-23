package com.proyecto.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.proyecto.auth.TestKeys;
import com.proyecto.auth.domain.Role;
import com.proyecto.auth.domain.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class JwtIssuerTest {

    private static final Instant NOW = Instant.parse("2026-01-01T10:00:00Z");
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    private final JwtIssuer issuer = new JwtIssuer(TestKeys.VALID.getPrivate(), clock, Duration.ofMinutes(15));
    private final User user = new User(UUID.randomUUID(), "ana@mail.com", "hash", Role.USER, NOW);

    private Jws<Claims> parse(String token) {
        return Jwts.parser().verifyWith(TestKeys.VALID.getPublic()).clock(() -> java.util.Date.from(NOW))
                .build().parseSignedClaims(token);
    }

    @Test
    void US_AUTH_02_firmaConRs256ConLosClaimsDeRnAuth09() {
        Jws<Claims> jws = parse(issuer.issue(user));

        assertThat(jws.getHeader().getAlgorithm()).isEqualTo("RS256");
        assertThat(jws.getPayload().getSubject()).isEqualTo(user.getId().toString());
        assertThat(jws.getPayload().get("email", String.class)).isEqualTo("ana@mail.com");
        assertThat(jws.getPayload().get("role", String.class)).isEqualTo("USER");
    }

    @Test
    void expiraA15MinutosExactos() {
        Claims claims = parse(issuer.issue(user)).getPayload();

        assertThat(claims.getIssuedAt().toInstant()).isEqualTo(NOW);
        assertThat(claims.getExpiration().toInstant()).isEqualTo(NOW.plus(Duration.ofMinutes(15)));
        assertThat(issuer.ttlSeconds()).isEqualTo(900);
    }

    @Test
    void elRolAdminViajaEnElToken() {
        User admin = new User(UUID.randomUUID(), "root@mail.com", "hash", Role.ADMIN, NOW);
        assertThat(parse(issuer.issue(admin)).getPayload().get("role")).isEqualTo("ADMIN");
    }

    @Test
    void noSeValidaConOtraClave() {
        String token = issuer.issue(user);
        assertThatThrownBy(() -> Jwts.parser().verifyWith(TestKeys.generate(2048).getPublic()).build()
                .parseSignedClaims(token)).isInstanceOf(JwtException.class);
    }

    @Test
    void elTokenNoContieneLaContrasenaNiSuHash() {
        String payload = new String(java.util.Base64.getUrlDecoder().decode(issuer.issue(user).split("\\.")[1]));
        assertThat(payload).doesNotContain("hash").doesNotContain("password");
    }
}
