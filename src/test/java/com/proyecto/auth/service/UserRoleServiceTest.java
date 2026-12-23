package com.proyecto.auth.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.proyecto.auth.domain.Role;
import com.proyecto.auth.domain.User;
import com.proyecto.auth.repository.UserRepository;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.slf4j.LoggerFactory;

class UserRoleServiceTest {

    private final UserRepository users = mock(UserRepository.class);
    private final UserRoleService service = new UserRoleService(users);

    private static final CallerIdentity ADMIN = new CallerIdentity(UUID.randomUUID(), Role.ADMIN);
    private static final CallerIdentity USER = new CallerIdentity(UUID.randomUUID(), Role.USER);

    private User existing(Role role) {
        User user = new User(UUID.randomUUID(), "ana@mail.com", "$2a$hash", role, Instant.parse("2026-01-01T10:00:00Z"));
        when(users.findByIdForUpdate(user.getId())).thenReturn(Optional.of(user));
        return user;
    }

    @Test
    void US_AUTH_05_CA1_unAdminPromueveAUnUser() {
        User target = existing(Role.USER);

        User result = service.changeRole(ADMIN, target.getId(), Role.ADMIN);

        assertThat(result).isSameAs(target);
        assertThat(target.getRole()).isEqualTo(Role.ADMIN);
    }

    @ParameterizedTest
    @CsvSource({"USER,USER", "USER,ADMIN", "ADMIN,USER", "ADMIN,ADMIN"})
    void US_AUTH_05_CA1_elAdminDejaAlUsuarioConElRolPedidoSeaCualSeaElQueTenia(Role before, Role wanted) {
        User target = existing(before);

        service.changeRole(ADMIN, target.getId(), wanted);

        assertThat(target.getRole()).isEqualTo(wanted);
    }

    @Test
    void US_AUTH_05_CA1_noTocaNingunOtroDatoDelUsuario() {
        User target = existing(Role.USER);

        service.changeRole(ADMIN, target.getId(), Role.ADMIN);

        assertThat(target.getEmail()).isEqualTo("ana@mail.com");
        assertThat(target.getPasswordHash()).isEqualTo("$2a$hash");
        assertThat(target.getCreatedAt()).isEqualTo(Instant.parse("2026-01-01T10:00:00Z"));
        assertThat(target.getFailedAttempts()).isZero();
        assertThat(target.getLockedUntil()).isNull();
    }

    @Test
    void borde_unAdminPuedeQuitarseElRolASiMismo() {
        User self = existing(Role.ADMIN);

        service.changeRole(new CallerIdentity(self.getId(), Role.ADMIN), self.getId(), Role.USER);

        assertThat(self.getRole()).isEqualTo(Role.USER);
    }

    @ParameterizedTest
    @EnumSource(Role.class)
    void US_AUTH_05_CA2_unUserNoPuedeCambiarRolesNiElSuyo(Role wanted) {
        User target = existing(Role.USER);

        assertThatThrownBy(() -> service.changeRole(new CallerIdentity(target.getId(), Role.USER), target.getId(), wanted))
                .isInstanceOf(ForbiddenException.class);

        assertThat(target.getRole()).isEqualTo(Role.USER);
    }

    @Test
    void US_AUTH_05_CA2_elRolSeCompruebaAntesDeBuscarAlUsuario() {
        UUID unknown = UUID.randomUUID();

        assertThatThrownBy(() -> service.changeRole(USER, unknown, Role.ADMIN)).isInstanceOf(ForbiddenException.class);

        verifyNoInteractions(users); // un USER no puede averiguar qué ids existen: no hay 404 para él
    }

    @Test
    void US_AUTH_05_CA3_usuarioInexistenteEs404() {
        UUID unknown = UUID.randomUUID();
        when(users.findByIdForUpdate(unknown)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.changeRole(ADMIN, unknown, Role.ADMIN)).isInstanceOf(UserNotFoundException.class);

        verify(users).findByIdForUpdate(unknown);
        verifyNoMoreInteractions(users); // no se crea nada
    }

    @Test
    void borde_buscaLaFilaConBloqueoParaNoPisarFallosDeLoginConcurrentes() {
        User target = existing(Role.USER);

        service.changeRole(ADMIN, target.getId(), Role.ADMIN);

        verify(users).findByIdForUpdate(target.getId());
        verifyNoMoreInteractions(users); // nada de findById sin bloqueo
    }

    @Test
    void elCambioQuedaEnElLogSinDatosSensibles() {
        Logger logger = (Logger) LoggerFactory.getLogger(UserRoleService.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            User target = existing(Role.USER);

            service.changeRole(ADMIN, target.getId(), Role.ADMIN);

            assertThat(appender.list).singleElement().satisfies(event -> {
                String message = event.getFormattedMessage();
                assertThat(message).contains(ADMIN.userId().toString(), target.getId().toString(), "ADMIN");
                assertThat(message).doesNotContain("$2a$hash").doesNotContain(target.getEmail());
            });
        } finally {
            logger.detachAppender(appender);
        }
    }
}
