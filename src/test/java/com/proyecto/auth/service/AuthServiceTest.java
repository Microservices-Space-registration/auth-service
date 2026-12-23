package com.proyecto.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.proyecto.auth.TestKeys;
import com.proyecto.auth.config.JwtProperties;
import com.proyecto.auth.domain.RefreshToken;
import com.proyecto.auth.domain.Role;
import com.proyecto.auth.domain.User;
import com.proyecto.auth.repository.RefreshTokenRepository;
import com.proyecto.auth.repository.UserRepository;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

class AuthServiceTest {

    private static final Instant NOW = Instant.parse("2026-01-01T10:00:00Z");
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    private final UserRepository users = mock(UserRepository.class);
    private final PasswordEncoder encoder = spy(new BCryptPasswordEncoder(4)); // costo mínimo: solo acelera la prueba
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

    @Nested
    class Login {

        private User userWith(String password) {
            return new User(UUID.randomUUID(), "ana@mail.com", encoder.encode(password), Role.USER, NOW.minusSeconds(3600));
        }

        private User existing(String password) {
            User user = userWith(password);
            when(users.findByEmailForUpdate("ana@mail.com")).thenReturn(Optional.of(user));
            return user;
        }

        @Test
        void US_AUTH_02_CA1_credencialesValidasDevuelvenAmbosTokens() {
            existing("Segura123");

            AuthTokens tokens = service.login("ana@mail.com", "Segura123");

            assertThat(tokens.accessToken()).isNotBlank();
            assertThat(tokens.refreshToken()).isNotBlank();
            assertThat(tokens.expiresIn()).isEqualTo(900);
        }

        @Test
        void normalizaElEmailAntesDeBuscar() {
            existing("Segura123");
            assertThat(service.login("  ANA@Mail.com ", "Segura123").accessToken()).isNotBlank();
        }

        @Test
        void US_AUTH_02_CA4_unLoginCorrectoReiniciaElContador() {
            User user = existing("Segura123");
            user.registerFailure(NOW);
            user.registerFailure(NOW);

            service.login("ana@mail.com", "Segura123");

            assertThat(user.getFailedAttempts()).isZero();
        }

        @Test
        void US_AUTH_02_CA2_contrasenaIncorrectaEsCredencialesInvalidasYCuenta1() {
            User user = existing("Segura123");

            assertThatThrownBy(() -> service.login("ana@mail.com", "Equivocada1"))
                    .isInstanceOf(InvalidCredentialsException.class);
            assertThat(user.getFailedAttempts()).isEqualTo(1);
            verify(refreshRepo, never()).save(any());
        }

        @Test
        void US_AUTH_02_CA2_emailInexistenteDaLaMismaExcepcionYElMismoMensaje() {
            existing("Segura123");
            Throwable wrongPassword = org.assertj.core.api.Assertions.catchThrowable(
                    () -> service.login("ana@mail.com", "Equivocada1"));
            Throwable unknownEmail = org.assertj.core.api.Assertions.catchThrowable(
                    () -> service.login("nadie@mail.com", "Equivocada1"));

            assertThat(unknownEmail).isInstanceOf(wrongPassword.getClass()).hasMessage(wrongPassword.getMessage());
        }

        @Test
        void RN_AUTH_04_conEmailInexistenteIgualComparaContraUnHashParaGastarElMismoTiempo() {
            when(users.findByEmailForUpdate("nadie@mail.com")).thenReturn(Optional.empty());
            org.mockito.Mockito.clearInvocations(encoder); // descarta la llamada del constructor

            assertThatThrownBy(() -> service.login("nadie@mail.com", "Equivocada1"))
                    .isInstanceOf(InvalidCredentialsException.class);
            verify(encoder).matches(org.mockito.ArgumentMatchers.eq("Equivocada1"), org.mockito.ArgumentMatchers.startsWith("$2"));
        }

        @Test
        void US_AUTH_02_CA3_elQuintoFalloSigueSiendo401PeroDejaLaCuentaBloqueada() {
            User user = existing("Segura123");

            for (int i = 1; i <= 5; i++) {
                assertThatThrownBy(() -> service.login("ana@mail.com", "Equivocada1"))
                        .isInstanceOf(InvalidCredentialsException.class);
            }

            assertThat(user.isLockedAt(NOW)).isTrue();
            assertThat(user.getLockedUntil()).isEqualTo(NOW.plus(Duration.ofMinutes(15)));
        }

        @Test
        void US_AUTH_02_CA3_conLaCuentaBloqueadaResponde423AunqueLaContrasenaSeaCorrecta() {
            User user = existing("Segura123");
            for (int i = 0; i < 5; i++) user.registerFailure(NOW);
            org.mockito.Mockito.clearInvocations(encoder);

            assertThatThrownBy(() -> service.login("ana@mail.com", "Segura123"))
                    .isInstanceOfSatisfying(AccountLockedException.class,
                            e -> assertThat(e.getRetryAfterSeconds()).isEqualTo(15 * 60));
            verify(encoder, never()).matches(any(), any()); // ni siquiera compara la contraseña
            verify(refreshRepo, never()).save(any());
            assertThat(user.getFailedAttempts()).isEqualTo(5); // un intento bloqueado no alarga el bloqueo
        }

        @Test
        void borde_elBloqueoSeLevantaExactamenteAlVencer() {
            User user = existing("Segura123");
            for (int i = 0; i < 5; i++) user.registerFailure(NOW.minus(Duration.ofMinutes(15)));
            // lockedUntil == NOW

            assertThat(service.login("ana@mail.com", "Segura123").accessToken()).isNotBlank();
            assertThat(user.getLockedUntil()).isNull();
        }

        @Test
        void unBloqueoVencidoMasUnFalloEmpiezaDeCeroYNoVuelveABloquear() {
            User user = existing("Segura123");
            for (int i = 0; i < 5; i++) user.registerFailure(NOW.minus(Duration.ofMinutes(30)));

            assertThatThrownBy(() -> service.login("ana@mail.com", "Equivocada1"))
                    .isInstanceOf(InvalidCredentialsException.class);
            assertThat(user.getFailedAttempts()).isEqualTo(1);
            assertThat(user.isLockedAt(NOW)).isFalse();
        }
    }

    @Nested
    class Refresh {

        private User userWith(Role role) {
            return new User(UUID.randomUUID(), "ana@mail.com", "hash", role, NOW.minusSeconds(3600));
        }

        /** Deja un refresh token vigente de {@code user} en la "base" y el usuario consultable por id. */
        private void validTokenOf(String raw, User user) {
            RefreshToken token = new RefreshToken(UUID.randomUUID(), user.getId(), UUID.randomUUID(),
                    RefreshTokenService.hash(raw), NOW.plus(Duration.ofDays(1)), NOW.minusSeconds(60));
            when(refreshRepo.findByTokenHashForUpdate(RefreshTokenService.hash(raw))).thenReturn(Optional.of(token));
            when(users.findById(user.getId())).thenReturn(Optional.of(user));
        }

        private Claims claims(String accessToken) {
            return Jwts.parser().verifyWith(TestKeys.VALID.getPublic()).clock(() -> Date.from(NOW)) // el reloj de la prueba, no el real
                    .build().parseSignedClaims(accessToken).getPayload();
        }

        @Test
        void US_AUTH_03_CA1_devuelveAccessYRefreshNuevosParaElDuenoDelToken() {
            User user = userWith(Role.USER);
            validTokenOf("viejo", user);

            AuthTokens tokens = service.refresh("viejo");

            assertThat(claims(tokens.accessToken()).getSubject()).isEqualTo(user.getId().toString());
            assertThat(claims(tokens.accessToken()).get("email")).isEqualTo("ana@mail.com");
            assertThat(tokens.refreshToken()).isNotBlank().isNotEqualTo("viejo");
            assertThat(tokens.tokenType()).isEqualTo("Bearer");
            assertThat(tokens.expiresIn()).isEqualTo(900);
        }

        @ParameterizedTest
        @EnumSource(Role.class)
        void US_AUTH_03_elAccessTokenNuevoLlevaElRolQueElUsuarioTieneAhoraEnLaBase(Role current) {
            User user = userWith(current);
            validTokenOf("viejo", user);

            assertThat(claims(service.refresh("viejo").accessToken()).get("role")).isEqualTo(current.name());
        }

        @Test
        void US_AUTH_03_CA2_unTokenReutilizadoRevocaLaFamiliaYNoEmiteNingunAccessToken() {
            User user = userWith(Role.USER);
            RefreshToken used = new RefreshToken(UUID.randomUUID(), user.getId(), UUID.randomUUID(),
                    RefreshTokenService.hash("usado"), NOW.plus(Duration.ofDays(1)), NOW.minusSeconds(60));
            used.markUsed(NOW.minusSeconds(5));
            when(refreshRepo.findByTokenHashForUpdate(RefreshTokenService.hash("usado"))).thenReturn(Optional.of(used));

            assertThatThrownBy(() -> service.refresh("usado")).isInstanceOf(InvalidRefreshTokenException.class);

            verify(refreshRepo).revokeFamily(used.getFamilyId(), NOW);
            verify(users, never()).findById(any());
            verify(refreshRepo, never()).save(any());
        }

        @Test
        void US_AUTH_03_CA3_unTokenInexistenteEs401() {
            when(refreshRepo.findByTokenHashForUpdate(any())).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.refresh("nada")).isInstanceOf(InvalidRefreshTokenException.class);
            verify(users, never()).findById(any());
        }

        @Test
        void US_AUTH_04_CA1_logoutRevocaLaFamiliaDelTokenSinNecesitarAlUsuario() {
            RefreshToken token = new RefreshToken(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(),
                    RefreshTokenService.hash("vigente"), NOW.plus(Duration.ofDays(1)), NOW.minusSeconds(60));
            when(refreshRepo.findByTokenHashForUpdate(RefreshTokenService.hash("vigente"))).thenReturn(Optional.of(token));

            service.logout("vigente");

            verify(refreshRepo).revokeFamily(token.getFamilyId(), NOW);
            verifyNoInteractions(users); // el logout no necesita al usuario ni emite tokens
            verify(refreshRepo, never()).save(any());
        }

        @Test
        void US_AUTH_04_CA2_logoutDeUnTokenDesconocidoOAusenteNoFalla() {
            when(refreshRepo.findByTokenHashForUpdate(any())).thenReturn(Optional.empty());

            service.logout("nada");
            service.logout(null);

            verify(refreshRepo, never()).revokeFamily(any(), any());
        }

        @Test
        void borde_siElUsuarioDelTokenYaNoExisteEs401() {
            RefreshToken orphan = new RefreshToken(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(),
                    RefreshTokenService.hash("huerfano"), NOW.plus(Duration.ofDays(1)), NOW.minusSeconds(60));
            when(refreshRepo.findByTokenHashForUpdate(RefreshTokenService.hash("huerfano"))).thenReturn(Optional.of(orphan));
            when(users.findById(orphan.getUserId())).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.refresh("huerfano")).isInstanceOf(InvalidRefreshTokenException.class);
        }
    }
}
