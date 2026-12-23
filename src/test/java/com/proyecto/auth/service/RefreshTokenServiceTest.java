package com.proyecto.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.proyecto.auth.config.JwtProperties;
import com.proyecto.auth.domain.RefreshToken;
import com.proyecto.auth.repository.RefreshTokenRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

class RefreshTokenServiceTest {

    private static final Instant NOW = Instant.parse("2026-01-01T10:00:00Z");
    private final RefreshTokenRepository repository = mock(RefreshTokenRepository.class);
    private final RefreshTokenService service = new RefreshTokenService(repository,
            Clock.fixed(NOW, ZoneOffset.UTC), new JwtProperties(null, Duration.ofMinutes(15), Duration.ofDays(7)));

    private RefreshToken savedOnce() {
        ArgumentCaptor<RefreshToken> captor = ArgumentCaptor.forClass(RefreshToken.class);
        verify(repository).save(captor.capture());
        return captor.getValue();
    }

    @Test
    void US_AUTH_01_guardaSoloElHashNuncaElTokenEnClaro() {
        UUID userId = UUID.randomUUID();
        String raw = service.issueNewFamily(userId);

        RefreshToken saved = savedOnce();
        assertThat(saved.getTokenHash()).isEqualTo(RefreshTokenService.hash(raw)).hasSize(64).isNotEqualTo(raw);
        assertThat(saved.getUserId()).isEqualTo(userId);
    }

    @Test
    void venceA7DiasExactos() {
        service.issueNewFamily(UUID.randomUUID());
        assertThat(savedOnce().getExpiresAt()).isEqualTo(NOW.plus(Duration.ofDays(7)));
        assertThat(service.ttlSeconds()).isEqualTo(7 * 24 * 3600);
    }

    @Test
    void cadaTokenYCadaFamiliaSonDistintos() {
        UUID userId = UUID.randomUUID();
        String a = service.issueNewFamily(userId);
        String b = service.issueNewFamily(userId);

        assertThat(a).isNotEqualTo(b).hasSizeGreaterThanOrEqualTo(43);
        ArgumentCaptor<RefreshToken> captor = ArgumentCaptor.forClass(RefreshToken.class);
        verify(repository, times(2)).save(captor.capture());
        assertThat(captor.getAllValues().get(0).getFamilyId()).isNotEqualTo(captor.getAllValues().get(1).getFamilyId());
    }

    @Test
    void elHashEsSha256ConocidoYDeterminista() {
        assertThat(RefreshTokenService.hash("abc"))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Nested
    class Rotar {

        private final UUID userId = UUID.randomUUID();
        private final UUID familyId = UUID.randomUUID();

        private RefreshToken stored(String raw, Instant expiresAt, Instant usedAt, Instant revokedAt) {
            RefreshToken token = new RefreshToken(UUID.randomUUID(), userId, familyId, RefreshTokenService.hash(raw),
                    expiresAt, NOW.minusSeconds(60));
            ReflectionTestUtils.setField(token, "usedAt", usedAt);
            ReflectionTestUtils.setField(token, "revokedAt", revokedAt);
            when(repository.findByTokenHashForUpdate(RefreshTokenService.hash(raw))).thenReturn(Optional.of(token));
            return token;
        }

        private RefreshToken valid(String raw) {
            return stored(raw, NOW.plus(Duration.ofDays(1)), null, null);
        }

        @Test
        void US_AUTH_03_CA1_marcaElAnteriorComoUsadoYEmiteOtroDeLaMismaFamilia() {
            RefreshToken old = valid("viejo");

            RefreshTokenService.Rotation rotation = service.rotate("viejo");

            assertThat(old.getUsedAt()).isEqualTo(NOW);
            assertThat(old.isRevoked()).isFalse();
            assertThat(rotation.userId()).isEqualTo(userId);
            assertThat(rotation.refreshToken()).isNotBlank().isNotEqualTo("viejo");
            RefreshToken fresh = savedOnce();
            assertThat(fresh.getFamilyId()).isEqualTo(familyId);
            assertThat(fresh.getUserId()).isEqualTo(userId);
            assertThat(fresh.getUsedAt()).isNull();
            assertThat(fresh.getRevokedAt()).isNull();
            verify(repository, never()).revokeFamily(any(), any());
        }

        @Test
        void US_AUTH_03_CA4_elTokenNuevoSeGuardaSoloComoHashYVenceA7DiasDesdeAhora() {
            valid("viejo");

            String nuevo = service.rotate("viejo").refreshToken();

            RefreshToken fresh = savedOnce();
            assertThat(fresh.getTokenHash()).isEqualTo(RefreshTokenService.hash(nuevo)).hasSize(64).isNotEqualTo(nuevo);
            assertThat(fresh.getExpiresAt()).isEqualTo(NOW.plus(Duration.ofDays(7)));
            assertThat(fresh.getCreatedAt()).isEqualTo(NOW);
        }

        @Test
        void US_AUTH_03_CA2_unTokenYaUsadoRevocaTodaLaFamiliaYSeRechaza() {
            stored("usado", NOW.plus(Duration.ofDays(1)), NOW.minusSeconds(5), null);

            assertThatThrownBy(() -> service.rotate("usado")).isInstanceOf(InvalidRefreshTokenException.class);

            verify(repository).revokeFamily(familyId, NOW);
            verify(repository, never()).save(any());
        }

        @Test
        void US_AUTH_03_CA2_unTokenRevocadoTambienRevocaLaFamiliaYSeRechaza() {
            stored("revocado", NOW.plus(Duration.ofDays(1)), null, NOW.minusSeconds(5));

            assertThatThrownBy(() -> service.rotate("revocado")).isInstanceOf(InvalidRefreshTokenException.class);

            verify(repository).revokeFamily(familyId, NOW);
            verify(repository, never()).save(any());
        }

        @Test
        void borde_usadoYVencidoCuentaComoReutilizacionYNoSoloComoVencido() {
            stored("viejo", NOW.minusSeconds(1), NOW.minus(Duration.ofDays(8)), null);

            assertThatThrownBy(() -> service.rotate("viejo")).isInstanceOf(InvalidRefreshTokenException.class);

            verify(repository).revokeFamily(familyId, NOW);
        }

        @Test
        void US_AUTH_03_CA3_inexistenteSeRechazaSinTocarNada() {
            when(repository.findByTokenHashForUpdate(RefreshTokenService.hash("nunca-existio"))).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.rotate("nunca-existio")).isInstanceOf(InvalidRefreshTokenException.class);

            verify(repository, never()).revokeFamily(any(), any());
            verify(repository, never()).save(any());
        }

        @Test
        void US_AUTH_03_CA3_vencidoSeRechazaYNoSeMarcaComoUsadoNiRevocaLaFamilia() {
            RefreshToken expired = stored("vencido", NOW.minusSeconds(1), null, null);

            assertThatThrownBy(() -> service.rotate("vencido")).isInstanceOf(InvalidRefreshTokenException.class);

            assertThat(expired.isUsed()).isFalse();
            verify(repository, never()).revokeFamily(any(), any());
            verify(repository, never()).save(any());
        }

        @Test
        void borde_venceExactamenteEnExpiresAt() {
            RefreshToken atTheLimit = stored("limite", NOW, null, null);

            assertThatThrownBy(() -> service.rotate("limite")).isInstanceOf(InvalidRefreshTokenException.class);
            assertThat(atTheLimit.isUsed()).isFalse();
        }

        @Test
        void borde_unNanosegundoAntesDeVencerTodaviaSirve() {
            RefreshToken almost = stored("casi", NOW.plusNanos(1), null, null);

            assertThat(service.rotate("casi").refreshToken()).isNotBlank();
            assertThat(almost.getUsedAt()).isEqualTo(NOW);
        }

        @ParameterizedTest
        @NullSource
        @ValueSource(strings = {"", " ", "   ", "\t", "\n", " \t\r\n "})
        void borde_tokenAusenteOEnBlancoSeRechazaSinConsultarLaBase(String raw) {
            assertThatThrownBy(() -> service.rotate(raw)).isInstanceOf(InvalidRefreshTokenException.class);

            verifyNoInteractions(repository);
        }

        @Test
        void borde_unTokenEnormeOConBasuraEsSimplementeInexistente() {
            String garbage = "' OR 1=1 --\u0000😀ñ".repeat(10_000);
            when(repository.findByTokenHashForUpdate(RefreshTokenService.hash(garbage))).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.rotate(garbage)).isInstanceOf(InvalidRefreshTokenException.class);
        }

        @Test
        void todosLosRechazosTienenElMismoMensajeParaNoRevelarElMotivo() {
            stored("usado", NOW.plus(Duration.ofDays(1)), NOW, null);
            stored("vencido", NOW.minusSeconds(1), null, null);

            Throwable inexistente = catchThrowable(() -> service.rotate("nada"));
            Throwable usado = catchThrowable(() -> service.rotate("usado"));
            Throwable vencido = catchThrowable(() -> service.rotate("vencido"));
            Throwable vacio = catchThrowable(() -> service.rotate(" "));

            assertThat(usado).isInstanceOf(InvalidRefreshTokenException.class).hasMessage(inexistente.getMessage());
            assertThat(vencido).hasMessage(inexistente.getMessage());
            assertThat(vacio).hasMessage(inexistente.getMessage());
        }

        @Test
        void laRotacionNoMuestraElTokenAlImprimirse() {
            valid("viejo");

            RefreshTokenService.Rotation rotation = service.rotate("viejo");

            assertThat(rotation.toString()).doesNotContain(rotation.refreshToken()).contains(userId.toString());
        }
    }

    @Nested
    class Revocar {

        private final UUID familyId = UUID.randomUUID();

        private void stored(String raw, Instant expiresAt, Instant usedAt, Instant revokedAt) {
            RefreshToken token = new RefreshToken(UUID.randomUUID(), UUID.randomUUID(), familyId, RefreshTokenService.hash(raw),
                    expiresAt, NOW.minusSeconds(60));
            ReflectionTestUtils.setField(token, "usedAt", usedAt);
            ReflectionTestUtils.setField(token, "revokedAt", revokedAt);
            when(repository.findByTokenHashForUpdate(RefreshTokenService.hash(raw))).thenReturn(Optional.of(token));
        }

        @Test
        void US_AUTH_04_CA1_revocaLaFamiliaDelTokenEnviado() {
            stored("vigente", NOW.plus(Duration.ofDays(1)), null, null);

            service.revoke("vigente");

            verify(repository).revokeFamily(familyId, NOW);
        }

        @Test
        void US_AUTH_04_CA2_repetirElLogoutNoFallaNiCambiaNada() {
            stored("ya-revocado", NOW.plus(Duration.ofDays(1)), null, NOW.minusSeconds(30));

            service.revoke("ya-revocado"); // la sentencia solo toca filas sin revocar: no pisa la fecha anterior

            verify(repository).revokeFamily(familyId, NOW);
        }

        @Test
        void borde_unTokenYaRotadoTambienCierraLaSesionYAsiCaeElSucesorVivo() {
            stored("viejo", NOW.plus(Duration.ofDays(1)), NOW.minusSeconds(5), null);

            service.revoke("viejo");

            verify(repository).revokeFamily(familyId, NOW);
        }

        @Test
        void borde_unTokenVencidoSeRevocaIgual() {
            stored("vencido", NOW.minusSeconds(1), null, null);

            service.revoke("vencido");

            verify(repository).revokeFamily(familyId, NOW);
        }

        @Test
        void borde_unTokenDesconocidoNoEsUnError() {
            when(repository.findByTokenHashForUpdate(RefreshTokenService.hash("nunca-existio"))).thenReturn(Optional.empty());

            service.revoke("nunca-existio");

            verify(repository, never()).revokeFamily(any(), any());
        }

        @ParameterizedTest
        @NullSource
        @ValueSource(strings = {"", " ", "   ", "\t", "\n"})
        void borde_sinTokenOEnBlancoNoConsultaLaBase(String raw) {
            service.revoke(raw);

            verifyNoInteractions(repository);
        }
    }
}
