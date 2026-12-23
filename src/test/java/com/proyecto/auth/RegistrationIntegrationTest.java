package com.proyecto.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.proyecto.auth.service.AuthTokens;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;

class RegistrationIntegrationTest extends IntegrationTestBase {

    @Autowired TestRestTemplate http;
    @Autowired JdbcTemplate jdbc;

    private ResponseEntity<AuthTokens> register(String email, String password) {
        return http.postForEntity("/auth/register", Map.of("email", email, "password", password), AuthTokens.class);
    }

    @Test
    void US_AUTH_01_CA1_registroDeExtremoAExtremo() {
        ResponseEntity<AuthTokens> response = register("ana1@mail.com", "Segura123");

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        Claims claims = Jwts.parser().verifyWith(TestKeys.VALID.getPublic()).build()
                .parseSignedClaims(response.getBody().accessToken()).getPayload();
        assertThat(claims.get("role")).isEqualTo("USER");
        assertThat(claims.get("email")).isEqualTo("ana1@mail.com");
        assertThat(claims.getExpiration().getTime() - claims.getIssuedAt().getTime()).isEqualTo(15 * 60 * 1000);
        assertThat(response.getBody().refreshToken()).isNotBlank();
        // ADR-0008: el mismo refresh token también viaja en la cookie HttpOnly
        assertThat(AuthApi.cookieValue(response)).isEqualTo(response.getBody().refreshToken());
        assertThat(AuthApi.setCookie(response)).contains("HttpOnly", "SameSite=Strict", "Path=/api/auth", "Max-Age=604800", "Secure");
    }

    @Test
    void US_AUTH_01_CA4_enLaBaseSoloHayBcryptYHashDelRefreshToken() {
        AuthTokens tokens = register("ana2@mail.com", "Segura123").getBody();

        String hash = jdbc.queryForObject("SELECT password_hash FROM users WHERE email = 'ana2@mail.com'", String.class);
        assertThat(hash).startsWith("$2").doesNotContain("Segura123");
        String stored = jdbc.queryForObject("""
                SELECT token_hash FROM refresh_tokens r JOIN users u ON u.id = r.user_id
                WHERE u.email = 'ana2@mail.com'""", String.class);
        assertThat(stored).hasSize(64).isNotEqualTo(tokens.refreshToken());
        assertThat(jdbc.queryForObject("SELECT count(*) FROM refresh_tokens WHERE token_hash = ?", Integer.class,
                tokens.refreshToken())).isZero();
    }

    @Test
    void US_AUTH_01_CA2_emailDuplicadoSinImportarMayusculasEs409() {
        register("ana3@mail.com", "Segura123");

        ResponseEntity<String> duplicado = http.postForEntity("/auth/register",
                Map.of("email", "  ANA3@Mail.com ", "password", "Otra12345"), String.class);

        assertThat(duplicado.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(duplicado.getHeaders().getContentType().toString()).contains("problem+json");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM users WHERE email = 'ana3@mail.com'", Integer.class))
                .isEqualTo(1);
    }

    @Test
    void elEmailSeGuardaNormalizado() {
        register("  MAYUS@Mail.COM ", "Segura123");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM users WHERE email = 'mayus@mail.com'", Integer.class))
                .isEqualTo(1);
    }

    @Test
    void US_AUTH_01_CA3_contrasenaCortaEs400YNoCreaNada() {
        ResponseEntity<String> response = http.postForEntity("/auth/register",
                Map.of("email", "ana4@mail.com", "password", "corta"), String.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getBody()).contains("password").doesNotContain("corta\"");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM users WHERE email = 'ana4@mail.com'", Integer.class))
                .isZero();
    }

    @Test
    void concurrencia_dosRegistrosSimultaneosDelMismoEmailSoloCreanUno() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Callable<HttpStatus> task = () -> HttpStatus.valueOf(register("race@mail.com", "Segura123").getStatusCode().value());
            Future<HttpStatus> a = pool.submit(task);
            Future<HttpStatus> b = pool.submit(task);

            assertThat(List.of(a.get(), b.get())).containsExactlyInAnyOrder(HttpStatus.CREATED, HttpStatus.CONFLICT);
            assertThat(jdbc.queryForObject("SELECT count(*) FROM users WHERE email = 'race@mail.com'", Integer.class))
                    .isEqualTo(1);
            assertThat(jdbc.queryForObject("""
                    SELECT count(*) FROM refresh_tokens r JOIN users u ON u.id = r.user_id
                    WHERE u.email = 'race@mail.com'""", Integer.class)).isEqualTo(1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void OpenAPI_documentaElRegistroConSusCodigosYSwaggerUiEstaDisponible() {
        String docs = http.getForObject("/v3/api-docs", String.class);
        assertThat(docs).contains("/auth/register").contains("\"201\"").contains("\"400\"").contains("\"409\"");

        ResponseEntity<String> ui = http.getForEntity("/swagger-ui/index.html", String.class);
        assertThat(ui.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void elHealthCheckResponde() {
        assertThat(http.getForObject("/actuator/health", String.class)).contains("UP");
    }
}
