package com.proyecto.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.proyecto.auth.config.AdminProperties;
import com.proyecto.auth.config.AdminSeeder;
import com.proyecto.auth.repository.UserRepository;
import com.proyecto.auth.service.AuthTokens;
import jakarta.validation.Validator;
import java.time.Clock;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.TestPropertySource;

/** El contexto arranca con ADMIN_EMAIL y ADMIN_PASSWORD definidas (el resto de pruebas arranca sin ellas). */
@ExtendWith(OutputCaptureExtension.class) // captura también lo que se escribe al arrancar el contexto de esta clase
@TestPropertySource(properties = {"auth.admin.email=  Admin@Seed.TEST ", "auth.admin.password=ClaveAdmin123"})
class AdminSeedIntegrationTest extends IntegrationTestBase {

    private static final String EMAIL = "admin@seed.test";
    private static final String PASSWORD = "ClaveAdmin123";

    @Autowired TestRestTemplate http;
    @Autowired JdbcTemplate jdbc;
    @Autowired AdminSeeder seeder;
    @Autowired UserRepository users;
    @Autowired PasswordEncoder encoder;
    @Autowired Clock clock;
    @Autowired Validator validator;
    AuthApi api;

    @BeforeEach
    void setUp() {
        api = new AuthApi(http);
    }

    private Map<String, Object> adminRow() {
        return jdbc.queryForMap("SELECT id, email, role, password_hash, failed_attempts, locked_until, created_at FROM users WHERE email = ?", EMAIL);
    }

    @Test
    void US_AUTH_05_CA4_alArrancarSeCreaElAdminConEmailNormalizadoRolAdminYBcrypt(CapturedOutput output) {
        Map<String, Object> admin = adminRow();

        assertThat(admin.get("role")).isEqualTo("ADMIN");
        assertThat((String) admin.get("password_hash")).startsWith("$2").doesNotContain(PASSWORD);
        assertThat(admin.get("failed_attempts")).isEqualTo(0);
        assertThat(admin.get("locked_until")).isNull();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM users WHERE email = ?", Integer.class, EMAIL)).isEqualTo(1);
        assertThat(output.getAll()).contains("ADMIN inicial creado: " + EMAIL);
    }

    @Test
    void elArranqueNoDejaLaContrasenaEnNingunLog(CapturedOutput output) {
        assertThat(output.getAll()).contains("ADMIN inicial").doesNotContain(PASSWORD);
        seeder.run(null);
        assertThat(output.getAll()).doesNotContain(PASSWORD);
    }

    @Test
    void US_AUTH_05_CA4_elAdminSembradoIniciaSesionConRolAdmin() throws Exception {
        AuthTokens tokens = api.loginOk("ADMIN@seed.test", PASSWORD); // el email se normaliza también al entrar

        assertThat(AuthApi.claims(tokens.accessToken()).get("role", String.class)).isEqualTo("ADMIN");
        assertThat(AuthApi.claims(tokens.accessToken()).getSubject()).isEqualTo(adminRow().get("id").toString());
        assertThat(http.postForEntity("/auth/login", Map.of("email", EMAIL, "password", PASSWORD + "x"), String.class).getStatusCode())
                .isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void US_AUTH_05_CA1_elAdminSembradoPromueveAOtroUsuarioYElRolLlegaASuProximoLogin() throws Exception {
        String adminId = AuthApi.claims(api.loginOk(EMAIL, PASSWORD).accessToken()).getSubject(); // lo que el gateway pondría en X-User-Id
        String email = AuthApi.uniqueEmail();
        UUID userId = UUID.fromString(AuthApi.claims(api.register(email, "Segura123").getBody().accessToken()).getSubject());

        ResponseEntity<String> response = api.changeRole(adminId, "ADMIN", userId.toString(), "{\"role\":\"ADMIN\"}");

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(AuthApi.claims(api.loginOk(email, "Segura123").accessToken()).get("role", String.class)).isEqualTo("ADMIN");
    }

    @Test
    void US_AUTH_05_CA4_arrancarOEjecutarDeNuevoNoCambiaNada() {
        Map<String, Object> before = adminRow();

        seeder.run(null);
        seeder.run(null);

        assertThat(adminRow()).isEqualTo(before); // misma fila: id, hash y fecha de creación
        assertThat(jdbc.queryForObject("SELECT count(*) FROM users WHERE email = ?", Integer.class, EMAIL)).isEqualTo(1);
    }

    @Test
    void US_AUTH_05_CA4_unaCuentaExistenteNoSePromueveNiSeLeCambiaLaContrasena() throws Exception {
        String email = AuthApi.uniqueEmail();
        api.register(email, "Segura123");
        Map<String, Object> before = jdbc.queryForMap("SELECT id, email, role, password_hash, created_at FROM users WHERE email = ?", email);

        new AdminSeeder(users, encoder, clock, validator, new AdminProperties(" " + email.toUpperCase() + " ", "OtraClave12345")).run(null);

        assertThat(jdbc.queryForMap("SELECT id, email, role, password_hash, created_at FROM users WHERE email = ?", email)).isEqualTo(before);
        assertThat(before.get("role")).isEqualTo("USER");
        assertThat(api.loginOk(email, "Segura123").accessToken()).isNotBlank(); // la contraseña de siempre sigue sirviendo
        assertThat(http.postForEntity("/auth/login", Map.of("email", email, "password", "OtraClave12345"), String.class).getStatusCode())
                .isEqualTo(HttpStatus.UNAUTHORIZED);
    }
}
