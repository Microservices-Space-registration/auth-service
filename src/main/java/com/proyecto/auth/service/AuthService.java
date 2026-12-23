package com.proyecto.auth.service;

import com.proyecto.auth.domain.Role;
import com.proyecto.auth.domain.User;
import com.proyecto.auth.repository.UserRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

    private final UserRepository users;
    private final PasswordEncoder encoder;
    private final JwtIssuer jwt;
    private final RefreshTokenService refreshTokens;
    private final Clock clock;
    /** Hash de relleno para gastar el mismo tiempo cuando el email no existe (evita enumerar por tiempos). */
    private final String dummyHash;

    public AuthService(UserRepository users, PasswordEncoder encoder, JwtIssuer jwt,
                       RefreshTokenService refreshTokens, Clock clock) {
        this.users = users;
        this.encoder = encoder;
        this.jwt = jwt;
        this.refreshTokens = refreshTokens;
        this.clock = clock;
        this.dummyHash = encoder.encode(UUID.randomUUID().toString());
    }

    /** RN-AUTH-01/02/03: email único normalizado, contraseña con BCrypt, rol USER siempre. */
    @Transactional
    public AuthTokens register(String email, String rawPassword) {
        String normalized = Emails.normalize(email);
        if (users.existsByEmail(normalized)) {
            throw new EmailAlreadyExistsException();
        }
        User user = new User(UUID.randomUUID(), normalized, encoder.encode(rawPassword), Role.USER, clock.instant());
        try {
            users.saveAndFlush(user);
        } catch (DataIntegrityViolationException e) { // dos registros simultáneos: gana la restricción UNIQUE
            throw new EmailAlreadyExistsException();
        }
        return tokensFor(user);
    }

    /**
     * RN-AUTH-04/05. Los fallos se guardan aunque se lance la excepción (noRollbackFor); sin eso el contador
     * nunca avanzaría. La fila del usuario queda bloqueada durante el intento.
     */
    @Transactional(noRollbackFor = {InvalidCredentialsException.class, AccountLockedException.class})
    public AuthTokens login(String email, String rawPassword) {
        Instant now = clock.instant();
        User user = users.findByEmailForUpdate(Emails.normalize(email)).orElse(null);
        if (user == null) {
            encoder.matches(rawPassword, dummyHash);
            throw new InvalidCredentialsException();
        }
        if (user.isLockedAt(now)) {
            Duration left = Duration.between(now, user.getLockedUntil());
            throw new AccountLockedException(left.getSeconds() + (left.getNano() > 0 ? 1 : 0)); // redondeo hacia arriba
        }
        if (!encoder.matches(rawPassword, user.getPasswordHash())) {
            user.registerFailure(now);
            throw new InvalidCredentialsException();
        }
        user.registerSuccess();
        return tokensFor(user);
    }

    private AuthTokens tokensFor(User user) {
        return new AuthTokens(jwt.issue(user), refreshTokens.issueNewFamily(user.getId()), "Bearer", jwt.ttlSeconds());
    }
}
