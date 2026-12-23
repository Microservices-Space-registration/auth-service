package com.proyecto.auth.domain;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class UserLockoutTest {

    private static final Instant NOW = Instant.parse("2026-01-01T10:00:00Z");
    private final User user = new User(UUID.randomUUID(), "ana@mail.com", "hash", Role.USER, NOW);

    private void fail(int times, Instant at) {
        for (int i = 0; i < times; i++) user.registerFailure(at);
    }

    @Test
    void cuentaNuevaNoEstaBloqueada() {
        assertThat(user.isLockedAt(NOW)).isFalse();
        assertThat(user.getFailedAttempts()).isZero();
    }

    @Test
    void RN_AUTH_05_cuatroFallosNoBloquean() {
        fail(4, NOW);
        assertThat(user.getFailedAttempts()).isEqualTo(4);
        assertThat(user.isLockedAt(NOW)).isFalse();
    }

    @Test
    void RN_AUTH_05_elQuintoFalloBloqueaExactamente15Minutos() {
        fail(5, NOW);
        assertThat(user.getLockedUntil()).isEqualTo(NOW.plus(Duration.ofMinutes(15)));
        assertThat(user.isLockedAt(NOW.plusSeconds(1))).isTrue();
    }

    @Test
    void borde_estaBloqueadaHastaUnInstanteAntesDelVencimientoYLibreEnElVencimiento() {
        fail(5, NOW);
        Instant until = user.getLockedUntil();
        assertThat(user.isLockedAt(until.minusNanos(1))).isTrue();
        assertThat(user.isLockedAt(until)).isFalse();
    }

    @Test
    void CA4_unExitoReiniciaElContadorYQuitaElBloqueo() {
        fail(4, NOW);
        user.registerSuccess();
        assertThat(user.getFailedAttempts()).isZero();
        fail(4, NOW); // vuelve a necesitar 5 seguidos
        assertThat(user.isLockedAt(NOW)).isFalse();
    }

    @Test
    void unBloqueoVencidoEmpiezaUnaCuentaNuevaEnLugarDeAcumular() {
        fail(5, NOW);
        Instant later = user.getLockedUntil().plusSeconds(1);

        user.registerFailure(later);

        assertThat(user.getFailedAttempts()).isEqualTo(1);
        assertThat(user.getLockedUntil()).isNull();
    }

    @Test
    void unExitoLimpiaUnBloqueoVencido() {
        fail(5, NOW);
        user.registerSuccess();
        assertThat(user.getLockedUntil()).isNull();
        assertThat(user.isLockedAt(NOW)).isFalse();
    }
}
