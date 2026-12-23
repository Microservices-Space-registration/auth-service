package com.proyecto.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.proyecto.auth.TestKeys;
import com.proyecto.auth.config.JwtProperties;
import com.proyecto.auth.domain.Role;
import com.proyecto.auth.domain.User;
import com.proyecto.auth.repository.RefreshTokenRepository;
import com.proyecto.auth.repository.UserRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

class AuthServiceTest {

    private static final Instant NOW = Instant.parse("2026-01-01T10:00:00Z");
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    private final UserRepository users = mock(UserRepository.class);
    private final PasswordEncoder encoder = new BCryptPasswordEncoder(4); // costo mínimo: solo acelera la prueba
    private final RefreshTokenRepository refreshRepo = mock(RefreshTokenRepository.class);
    private final AuthService service = new AuthService(users, encoder,
            new JwtIssuer(TestKeys.VALID.getPrivate(), clock, Duration.ofMinutes(15)),
            new RefreshTokenService(refreshRepo, clock, new JwtProperties(null, Duration.ofMinutes(15), Duration.ofDays(7))),
            clock);

    private User savedUser() {
        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(users).saveAndFlush(captor.capture());
        return captor.getValue();
    }

    @Nested
    class CasoFeliz {
        @Test
        void US_AUTH_01_CA1_creaLaCuentaConRolUserYDevuelveAmbosTokens() {
            AuthTokens tokens = service.register("ana@mail.com", "Segura123");

            User user = savedUser();
            assertThat(user.getRole()).isEqualTo(Role.USER);
            assertThat(user.getCreatedAt()).isEqualTo(NOW);
            assertThat(tokens.accessToken()).isNotBlank();
            assertThat(tokens.refreshToken()).isNotBlank();
            assertThat(tokens.tokenType()).isEqualTo("Bearer");
            assertThat(tokens.expiresIn()).isEqualTo(900);
        }

        @Test
        void US_AUTH_01_CA4_guardaBcryptNuncaLaContrasenaEnClaro() {
            service.register("ana@mail.com", "Segura123");

            String hash = savedUser().getPasswordHash();
            assertThat(hash).startsWith("$2").isNotEqualTo("Segura123").doesNotContain("Segura123");
            assertThat(encoder.matches("Segura123", hash)).isTrue();
        }

        @Test
        void RN_AUTH_01_normalizaElEmailAntesDeCompararYGuardar() {
            service.register("  ANA@Mail.com ", "Segura123");

            verify(users).existsByEmail("ana@mail.com");
            assertThat(savedUser().getEmail()).isEqualTo("ana@mail.com");
        }
    }

    @Nested
    class CasosNoFelices {
        @Test
        void US_AUTH_01_CA2_emailDuplicadoLanza409SinGuardarNiEmitirTokens() {
            when(users.existsByEmail("ana@mail.com")).thenReturn(true);

            assertThatThrownBy(() -> service.register("ANA@mail.com", "Segura123"))
                    .isInstanceOf(EmailAlreadyExistsException.class);
            verify(users, never()).saveAndFlush(any());
            verify(refreshRepo, never()).save(any());
        }

        @Test
        void registroSimultaneo_laRestriccionUniqueSeTraduceAEmailDuplicado() {
            when(users.saveAndFlush(any())).thenThrow(new DataIntegrityViolationException("uq"));

            assertThatThrownBy(() -> service.register("ana@mail.com", "Segura123"))
                    .isInstanceOf(EmailAlreadyExistsException.class);
            verify(refreshRepo, never()).save(any());
        }
    }
}
