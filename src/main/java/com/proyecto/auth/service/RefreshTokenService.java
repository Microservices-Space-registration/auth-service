package com.proyecto.auth.service;

import com.proyecto.auth.domain.RefreshToken;
import com.proyecto.auth.repository.RefreshTokenRepository;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;
import org.springframework.stereotype.Service;

/** Emite refresh tokens opacos y guarda solo su hash SHA-256 (RN-AUTH-08). */
@Service
public class RefreshTokenService {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final RefreshTokenRepository repository;
    private final Clock clock;
    private final Duration ttl;

    public RefreshTokenService(RefreshTokenRepository repository, Clock clock,
                               com.proyecto.auth.config.JwtProperties props) {
        this.repository = repository;
        this.clock = clock;
        this.ttl = props.refreshTtl();
    }

    /** Abre una familia nueva (login o registro) y devuelve el token en claro, que no se vuelve a ver. */
    public String issueNewFamily(UUID userId) {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String raw = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        Instant now = clock.instant();
        repository.save(new RefreshToken(UUID.randomUUID(), userId, UUID.randomUUID(), hash(raw), now.plus(ttl), now));
        return raw;
    }

    public static String hash(String raw) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e); // SHA-256 existe en toda JVM
        }
    }

    public long ttlSeconds() {
        return ttl.toSeconds();
    }
}
