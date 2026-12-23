package com.proyecto.auth.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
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
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

class AdminSeederTest {

    private static final Instant NOW = Instant.parse("2026-01-01T10:00:00Z");
    private static final Validator VALIDATOR = Validation.buildDefaultValidatorFactory().getValidator();
    private static final String PASSWORD = "ClaveAdmin123";

    private final UserRepository users = mock(UserRepository.class);
    private final PasswordEncoder encoder = new BCryptPasswordEncoder(4); // costo mínimo: solo acelera la prueba
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
    private final Logger logger = (Logger) LoggerFactory.getLogger(AdminSeeder.class);
    private ListAppender<ILoggingEvent> logs;

    @BeforeEach
    void captureLogs() {
        logs = new ListAppender<>();
        logs.start();
        logger.addAppender(logs);
    }

    @AfterEach
    void releaseLogs() {
        logger.detachAppender(logs);
    }

    private void run(String email, String password) {
        new AdminSeeder(users, encoder, clock, VALIDATOR, new AdminProperties(email, password)).run(null);
    }

    private User created() {
        ArgumentCaptor<User> captor = ArgumentCaptor.forClass(User.class);
        verify(users).saveAndFlush(captor.capture());
        return captor.getValue();
    }

    private String allLogs() {
        return logs.list.stream().map(ILoggingEvent::getFormattedMessage).collect(Collectors.joining("\n"));
    }

    @Test
    void US_AUTH_05_CA4_creaElAdminConElEmailNormalizadoRolAdminYBcrypt() {
        run("  Admin@Mail.COM ", PASSWORD);

        User admin = created();
        assertThat(admin.getEmail()).isEqualTo("admin@mail.com");
        assertThat(admin.getRole()).isEqualTo(Role.ADMIN);
        assertThat(admin.getCreatedAt()).isEqualTo(NOW);
        assertThat(admin.getId()).isNotNull();
        assertThat(admin.getPasswordHash()).startsWith("$2").isNotEqualTo(PASSWORD).doesNotContain(PASSWORD);
        assertThat(encoder.matches(PASSWORD, admin.getPasswordHash())).isTrue();
        assertThat(admin.getFailedAttempts()).isZero();
        assertThat(admin.getLockedUntil()).isNull();
    }

    @ParameterizedTest
    @ValueSource(ints = {8, 72})
    void borde_contrasenasEnLosLimitesDeRn02SeAceptan(int length) {
        run("admin@mail.com", "a".repeat(length));

        assertThat(created().getRole()).isEqualTo(Role.ADMIN);
    }

    @Test
    void borde_36EnesQuePesan72BytesSeAceptan() {
        run("admin@mail.com", "ñ".repeat(36));

        assertThat(created().getRole()).isEqualTo(Role.ADMIN);
    }

    @Test
    void US_AUTH_05_CA4_siElEmailYaExisteNoSeTocaNada() {
        when(users.existsByEmail("admin@mail.com")).thenReturn(true);

        run("Admin@Mail.com", PASSWORD);

        verify(users).existsByEmail("admin@mail.com"); // se compara normalizado
        verifyNoMoreInteractions(users); // ni save, ni promoción, ni cambio de contraseña
    }

    @Test
    void borde_siOtraInstanciaLoCreoAlMismoTiempoNoEsUnError() {
        when(users.saveAndFlush(any())).thenThrow(new DataIntegrityViolationException("uk_users_email"));

        assertThatCode(() -> run("admin@mail.com", PASSWORD)).doesNotThrowAnyException();

        assertThat(allLogs()).contains("ya existe");
    }

    @Test
    void borde_otroErrorDeLaBaseNoSeTragaYElServicioNoArranca() {
        when(users.saveAndFlush(any())).thenThrow(new IllegalStateException("base caída"));
        assertThatThrownBy(() -> run("admin@mail.com", PASSWORD)).hasMessage("base caída");

        when(users.existsByEmail("otro@mail.com")).thenThrow(new IllegalStateException("sin conexión"));
        assertThatThrownBy(() -> run("otro@mail.com", PASSWORD)).hasMessage("sin conexión");
    }

    // --- sin seed ---

    @ParameterizedTest
    @CsvSource(value = {"null,null", "'',''", "null,''", "'',null"}, nullValues = "null")
    void ningunaDefinidaNoHaceNada(String email, String password) {
        run(email, password);

        verifyNoInteractions(users);
        assertThat(logs.list).isEmpty();
    }

    // --- una sola variable: el servicio no arranca ---

    @ParameterizedTest
    @NullAndEmptySource
    void US_AUTH_05_CA4_soloElEmailFalla(String password) {
        assertThatThrownBy(() -> run("admin@mail.com", password))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("falta ADMIN_PASSWORD")
                .hasMessageNotContaining("admin@mail.com");
        verifyNoInteractions(users);
    }

    @ParameterizedTest
    @NullAndEmptySource
    void US_AUTH_05_CA4_soloLaContrasenaFalla(String email) {
        assertThatThrownBy(() -> run(email, PASSWORD))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("falta ADMIN_EMAIL")
                .hasMessageNotContaining(PASSWORD);
        verifyNoInteractions(users);
    }

    // --- valores inválidos: el servicio no arranca, sin repetir lo recibido ---

    @ParameterizedTest
    @ValueSource(strings = {"corta", "1234567", "         "})
    void contrasenaInvalidaFalla(String password) {
        assertThatThrownBy(() -> run("admin@mail.com", password))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("ADMIN_PASSWORD")
                .hasMessageNotContaining("ADMIN_EMAIL");
        verifyNoInteractions(users);
    }

    @Test
    void contrasenaDe73CaracteresFalla() {
        assertThatThrownBy(() -> run("admin@mail.com", "a".repeat(73)))
                .hasMessageContaining("ADMIN_PASSWORD debe tener entre 8 y 72 caracteres");
        verifyNoInteractions(users);
    }

    @Test
    void borde_37EnesQuePesan74BytesFallan() {
        assertThatThrownBy(() -> run("admin@mail.com", "ñ".repeat(37)))
                .hasMessageContaining("ADMIN_PASSWORD no puede superar 72 bytes en UTF-8");
        verifyNoInteractions(users);
    }

    @ParameterizedTest
    @ValueSource(strings = {"sin-arroba", "@mail.com", "admin@", "ad min@mail.com", "   "})
    void emailInvalidoFalla(String email) {
        assertThatThrownBy(() -> run(email, PASSWORD))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("ADMIN_EMAIL")
                .hasMessageNotContaining("ADMIN_PASSWORD");
        verifyNoInteractions(users);
    }

    @Test
    void emailDeMasDe254CaracteresFalla() {
        assertThatThrownBy(() -> run("a".repeat(250) + "@mail.com", PASSWORD))
                .hasMessageContaining("ADMIN_EMAIL no puede superar 254 caracteres");
    }

    @Test
    void conAmbosInvalidosElMensajeNombraLosDosCamposPeroNoLosValores() {
        assertThatThrownBy(() -> run("sin-arroba-secreto", "corta"))
                .hasMessageContaining("ADMIN_EMAIL")
                .hasMessageContaining("ADMIN_PASSWORD")
                .hasMessageNotContaining("sin-arroba-secreto")
                .hasMessageNotContaining("corta");
    }

    @Test
    void borde_unaContrasenaInvalidaFallaAunqueElEmailYaExista() {
        when(users.existsByEmail("admin@mail.com")).thenReturn(true);

        assertThatThrownBy(() -> run("admin@mail.com", "corta")).hasMessageContaining("ADMIN_PASSWORD");
        verify(users, never()).existsByEmail(any()); // la configuración se valida antes de mirar la base
    }

    // --- la contraseña no sale en logs ni en toString ---

    @Test
    void laContrasenaNuncaApareceEnLosLogsAlCrearNiAlEncontrarlo() {
        run("admin@mail.com", PASSWORD);
        when(users.existsByEmail("admin@mail.com")).thenReturn(true);
        run("admin@mail.com", PASSWORD);
        when(users.saveAndFlush(any())).thenThrow(new DataIntegrityViolationException("uk"));
        when(users.existsByEmail("otro@mail.com")).thenReturn(false);
        run("otro@mail.com", PASSWORD);

        List<String> messages = logs.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
        assertThat(messages).hasSize(3).allSatisfy(message -> assertThat(message).doesNotContain(PASSWORD));
        assertThat(messages.get(0)).isEqualTo("ADMIN inicial creado: admin@mail.com");
        assertThat(messages.get(1)).contains("ya existe");
    }

    @Test
    void adminPropertiesNoMuestraLaContrasenaEnToString() {
        assertThat(new AdminProperties("admin@mail.com", PASSWORD).toString())
                .isEqualTo("AdminProperties[email=admin@mail.com]")
                .doesNotContain(PASSWORD);
    }
}
