package com.proyecto.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import com.proyecto.auth.config.JwtProperties;
import com.proyecto.auth.domain.RefreshToken;
import com.proyecto.auth.repository.RefreshTokenRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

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
}
