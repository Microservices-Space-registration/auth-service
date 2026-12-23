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
import java.util.Optional;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Emite y rota refresh tokens opacos; guarda solo su hash SHA-256 (RN-AUTH-07 y 08). */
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

    /** Dueño de la sesión y el refresh token nuevo en claro (que no se vuelve a ver). */
    public record Rotation(UUID userId, String refreshToken) {
        @Override
        public String toString() { // el token nunca debe aparecer en logs
            return "Rotation[userId=" + userId + "]";
        }
    }

    /** Abre una familia nueva (login o registro) y devuelve el token en claro, que no se vuelve a ver. */
    public String issueNewFamily(UUID userId) {
        return issue(userId, UUID.randomUUID(), clock.instant());
    }

    /**
     * RN-AUTH-07: marca el token como usado y emite otro de la misma familia. RN-AUTH-08: si ya estaba usado o
     * revocado se revoca toda la familia. La fila queda bloqueada, así que de dos peticiones simultáneas con el
     * mismo token una rota y la otra cuenta como reutilización. Todos los rechazos lanzan la misma excepción; la
     * revocación se guarda igualmente (noRollbackFor), si no el 401 deshacería justo lo que protege.
     */
    @Transactional(noRollbackFor = InvalidRefreshTokenException.class)
    public Rotation rotate(String raw) {
        Instant now = clock.instant();
        RefreshToken token = lock(raw).orElseThrow(InvalidRefreshTokenException::new);
        if (token.isUsed() || token.isRevoked()) {
            repository.revokeFamily(token.getFamilyId(), now);
            throw new InvalidRefreshTokenException();
        }
        if (token.isExpiredAt(now)) {
            throw new InvalidRefreshTokenException();
        }
        token.markUsed(now);
        return new Rotation(token.getUserId(), issue(token.getUserId(), token.getFamilyId(), now));
    }

    /**
     * RN-AUTH-08: el logout revoca la familia del token enviado, es decir, la sesión entera: así tampoco queda vivo
     * el sucesor de un token viejo. Idempotente: un token ausente, desconocido, vencido o ya revocado no es un error.
     */
    @Transactional
    public void revoke(String raw) {
        lock(raw).ifPresent(token -> repository.revokeFamily(token.getFamilyId(), clock.instant()));
    }

    private Optional<RefreshToken> lock(String raw) {
        return raw == null || raw.isBlank() ? Optional.empty() : repository.findByTokenHashForUpdate(hash(raw));
    }

    private String issue(UUID userId, UUID familyId, Instant now) {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String raw = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        repository.save(new RefreshToken(UUID.randomUUID(), userId, familyId, hash(raw), now.plus(ttl), now));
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
