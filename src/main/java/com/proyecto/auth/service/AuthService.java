package com.proyecto.auth.service;

import com.proyecto.auth.domain.Role;
import com.proyecto.auth.domain.User;
import com.proyecto.auth.repository.UserRepository;
import java.time.Clock;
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

    public AuthService(UserRepository users, PasswordEncoder encoder, JwtIssuer jwt,
                       RefreshTokenService refreshTokens, Clock clock) {
        this.users = users;
        this.encoder = encoder;
        this.jwt = jwt;
        this.refreshTokens = refreshTokens;
        this.clock = clock;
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

    private AuthTokens tokensFor(User user) {
        return new AuthTokens(jwt.issue(user), refreshTokens.issueNewFamily(user.getId()), "Bearer", jwt.ttlSeconds());
    }
}
