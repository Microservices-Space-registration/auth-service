package com.proyecto.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.proyecto.auth.service.AuthTokens;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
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

class LoginIntegrationTest extends IntegrationTestBase {

    @Autowired TestRestTemplate http;
    @Autowired JdbcTemplate jdbc;

    private String newUser() {
        String email = "u" + UUID.randomUUID().toString().substring(0, 8) + "@mail.com";
        assertThat(http.postForEntity("/auth/register", Map.of("email", email, "password", "Segura123"), String.class)
                .getStatusCode()).isEqualTo(HttpStatus.CREATED);
        return email;
    }

    private ResponseEntity<String> login(String email, String password) {
        return http.postForEntity("/auth/login", Map.of("email", email, "password", password), String.class);
    }

    private int failedAttempts(String email) {
        return jdbc.queryForObject("SELECT failed_attempts FROM users WHERE email = ?", Integer.class, email);
    }

    @Test
    void US_AUTH_02_CA1_loginDeExtremoAExtremo() {
        String email = newUser();

        ResponseEntity<AuthTokens> response = http.postForEntity("/auth/login",
                Map.of("email", email.toUpperCase(), "password", "Segura123"), AuthTokens.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        Claims claims = Jwts.parser().verifyWith(TestKeys.VALID.getPublic()).build()
                .parseSignedClaims(response.getBody().accessToken()).getPayload();
        assertThat(claims.get("email")).isEqualTo(email);
        assertThat(claims.get("role")).isEqualTo("USER");
        assertThat(claims.getExpiration().getTime() - claims.getIssuedAt().getTime()).isEqualTo(15 * 60 * 1000);
        // ADR-0008: el mismo refresh token también viaja en la cookie HttpOnly
        assertThat(AuthApi.cookieValue(response)).isEqualTo(response.getBody().refreshToken());
        assertThat(AuthApi.setCookie(response)).contains("HttpOnly", "SameSite=Strict", "Path=/api/auth", "Max-Age=604800", "Secure");
        // registro + login = dos sesiones, cada una con su propia familia de refresh tokens
        assertThat(jdbc.queryForObject("""
                SELECT count(DISTINCT family_id) FROM refresh_tokens r JOIN users u ON u.id = r.user_id
                WHERE u.email = ?""", Integer.class, email)).isEqualTo(2);
    }

    @Test
    void US_AUTH_02_CA2_emailInexistenteYContrasenaIncorrectaSonIndistinguibles() throws Exception {
        String email = newUser();
        ObjectMapperHolder m = new ObjectMapperHolder();

        ResponseEntity<String> wrongPassword = login(email, "Equivocada1");
        ResponseEntity<String> unknownEmail = login("nadie-" + UUID.randomUUID() + "@mail.com", "Equivocada1");

        assertThat(wrongPassword.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(unknownEmail.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(wrongPassword.getHeaders().getContentType().toString()).contains("problem+json");
        JsonNode a = m.read(wrongPassword.getBody());
        JsonNode b = m.read(unknownEmail.getBody());
        assertThat(a.get("title")).isEqualTo(b.get("title"));
        assertThat(a.get("detail")).isEqualTo(b.get("detail"));
        assertThat(a.get("status")).isEqualTo(b.get("status"));
    }

    @Test
    void US_AUTH_02_CA3_cincoFallosBloqueanYSeGuardanAunqueLaRespuestaSeaUnError() {
        String email = newUser();

        for (int i = 1; i <= 5; i++) {
            assertThat(login(email, "Equivocada1").getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
            assertThat(failedAttempts(email)).isEqualTo(i); // si la transacción hiciera rollback, esto sería 0
        }
        ResponseEntity<String> blocked = login(email, "Segura123"); // contraseña correcta

        assertThat(blocked.getStatusCode()).isEqualTo(HttpStatus.LOCKED);
        assertThat(blocked.getHeaders().getContentType().toString()).contains("problem+json");
        assertThat(Long.parseLong(blocked.getHeaders().getFirst("Retry-After"))).isBetween(890L, 900L);
        assertThat(jdbc.queryForObject("SELECT locked_until IS NOT NULL FROM users WHERE email = ?", Boolean.class, email))
                .isTrue();
    }

    @Test
    void US_AUTH_02_CA3_cuatroFallosNoBloquean() {
        String email = newUser();
        for (int i = 0; i < 4; i++) login(email, "Equivocada1");

        assertThat(login(email, "Segura123").getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void US_AUTH_02_CA4_unLoginCorrectoReiniciaElContador() {
        String email = newUser();
        for (int i = 0; i < 3; i++) login(email, "Equivocada1");
        assertThat(failedAttempts(email)).isEqualTo(3);

        assertThat(login(email, "Segura123").getStatusCode()).isEqualTo(HttpStatus.OK);

        assertThat(failedAttempts(email)).isZero();
        for (int i = 0; i < 4; i++) login(email, "Equivocada1"); // otra vez hacen falta 5 seguidos
        assertThat(login(email, "Segura123").getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void elBloqueoVencidoSeLevantaYElLoginFunciona() {
        String email = newUser();
        for (int i = 0; i < 5; i++) login(email, "Equivocada1");
        jdbc.update("UPDATE users SET locked_until = now() - interval '1 second' WHERE email = ?", email);

        assertThat(login(email, "Segura123").getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(failedAttempts(email)).isZero();
        assertThat(jdbc.queryForObject("SELECT locked_until IS NULL FROM users WHERE email = ?", Boolean.class, email))
                .isTrue();
    }

    @Test
    void concurrencia_diezIntentosFallidosSimultaneosCuentanExactamenteCinco401Y_cinco423() throws Exception {
        String email = newUser();
        ExecutorService pool = Executors.newFixedThreadPool(10);
        try {
            Callable<Integer> attempt = () -> login(email, "Equivocada1").getStatusCode().value();
            List<Future<Integer>> futures = new ArrayList<>();
            for (int i = 0; i < 10; i++) futures.add(pool.submit(attempt));
            List<Integer> codes = new ArrayList<>();
            for (Future<Integer> f : futures) codes.add(f.get());

            assertThat(codes).containsOnly(401, 423);
            assertThat(codes.stream().filter(c -> c == 401).count()).isEqualTo(5);
            assertThat(codes.stream().filter(c -> c == 423).count()).isEqualTo(5);
            assertThat(failedAttempts(email)).isEqualTo(5);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void loginSinCuerpoOSinCamposEs400() {
        assertThat(http.postForEntity("/auth/login", Map.of(), String.class).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void OpenAPI_documentaElLoginConSusCodigos() {
        String docs = http.getForObject("/v3/api-docs", String.class);
        assertThat(docs).contains("/auth/login").contains("\"423\"").contains("\"401\"");
    }

    /** Pequeño ayudante para no repetir el manejo de la excepción de Jackson. */
    private static final class ObjectMapperHolder {
        private final com.fasterxml.jackson.databind.ObjectMapper mapper = new com.fasterxml.jackson.databind.ObjectMapper();

        JsonNode read(String json) throws Exception {
            return mapper.readTree(json);
        }
    }
}
