package com.proyecto.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.proyecto.auth.service.AuthTokens;
import com.proyecto.auth.service.RefreshTokenService;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;

class LogoutIntegrationTest extends IntegrationTestBase {

    @Autowired TestRestTemplate http;
    @Autowired JdbcTemplate jdbc;
    AuthApi api;

    @BeforeEach
    void setUp() {
        api = new AuthApi(http);
    }

    private static String hash(String raw) {
        return RefreshTokenService.hash(raw);
    }

    private UUID familyOf(String raw) {
        return jdbc.queryForObject("SELECT family_id FROM refresh_tokens WHERE token_hash = ?", UUID.class, hash(raw));
    }

    private int unrevokedIn(UUID family) {
        return jdbc.queryForObject("SELECT count(*) FROM refresh_tokens WHERE family_id = ? AND revoked_at IS NULL",
                Integer.class, family);
    }

    private static void assertCookieCleared(ResponseEntity<?> response) {
        assertThat(AuthApi.setCookie(response)).startsWith("refresh_token=;")
                .contains("; Max-Age=0", "; Path=/api/auth", "; Secure", "; HttpOnly", "; SameSite=Strict",
                        "; Expires=Thu, 01 Jan 1970 00:00:00 GMT");
    }

    @Test
    void US_AUTH_04_CA1_logoutConLaCookieEs204BorraLaCookieYElTokenYaNoRenueva() {
        AuthTokens tokens = api.registerNew();

        ResponseEntity<String> response = api.logoutWithCookie(tokens.refreshToken());

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(response.getBody()).isNull();
        assertCookieCleared(response);
        assertThat(api.refreshWithCookie(tokens.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(api.refreshWithBody(tokens.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(jdbc.queryForObject("SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE token_hash = ?", Boolean.class,
                hash(tokens.refreshToken()))).isTrue();
    }

    @Test
    void US_AUTH_04_CA1_logoutConElCuerpoParaClientesQueNoSonNavegador() {
        AuthTokens tokens = api.registerNew();

        ResponseEntity<String> response = api.logoutWithBody(tokens.refreshToken());

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
        assertCookieCleared(response);
        assertThat(api.refreshWithBody(tokens.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void US_AUTH_04_CA2_repetirElLogoutSigueSiendo204() {
        AuthTokens tokens = api.registerNew();

        assertThat(api.logoutWithCookie(tokens.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
        ResponseEntity<String> again = api.logoutWithCookie(tokens.refreshToken());

        assertThat(again.getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
        assertCookieCleared(again);
    }

    @Test
    void US_AUTH_04_extremoAExtremoRegistroRefreshLogoutYRefreshEs401() throws Exception {
        AuthTokens registered = api.registerNew();
        ResponseEntity<String> refreshed = api.refreshWithCookie(registered.refreshToken());
        assertThat(refreshed.getStatusCode()).isEqualTo(HttpStatus.OK);
        String currentCookie = AuthApi.cookieValue(refreshed); // la cookie que el navegador guardó tras renovar

        assertThat(api.logoutWithCookie(currentCookie).getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);

        assertThat(api.refreshWithCookie(currentCookie).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(api.refreshWithCookie(registered.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void borde_unTokenYaRotadoTambienCierraLaSesionYElSucesorQuedaRevocado() throws Exception {
        AuthTokens first = api.registerNew();
        AuthTokens second = api.refreshOk(first.refreshToken());

        assertThat(api.logoutWithBody(first.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);

        assertThat(unrevokedIn(familyOf(first.refreshToken()))).isZero();
        assertThat(api.refreshWithBody(second.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void borde_elLogoutNoTocaLasOtrasSesionesDelMismoUsuario() throws Exception {
        String email = AuthApi.uniqueEmail();
        AuthTokens registration = api.register(email, "Segura123").getBody();
        AuthTokens otherSession = AuthApi.JSON.readValue(
                http.postForEntity("/auth/login", Map.of("email", email, "password", "Segura123"), String.class).getBody(),
                AuthTokens.class);

        assertThat(api.logoutWithCookie(registration.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);

        assertThat(api.refreshOk(otherSession.refreshToken()).refreshToken()).isNotBlank();
    }

    @Test
    void borde_conCookieYCuerpoSoloSeCierraLaSesionDeLaCookie() throws Exception {
        AuthTokens cookieSession = api.registerNew();
        AuthTokens bodySession = api.registerNew();
        HttpHeaders headers = new HttpHeaders();
        headers.add(HttpHeaders.COOKIE, "refresh_token=" + cookieSession.refreshToken());
        headers.setContentType(MediaType.APPLICATION_JSON);

        ResponseEntity<String> response = http.exchange("/auth/logout", HttpMethod.POST,
                new HttpEntity<>(Map.of("refreshToken", bodySession.refreshToken()), headers), String.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(api.refreshWithBody(cookieSession.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(api.refreshOk(bodySession.refreshToken()).refreshToken()).isNotBlank();
    }

    @Test
    void borde_sinTokenDesconocidoVacioOConBasuraEs204YBorraLaCookie() {
        List<ResponseEntity<String>> responses = new ArrayList<>();
        responses.add(http.postForEntity("/auth/logout", null, String.class)); // ni cookie ni cuerpo
        responses.add(http.postForEntity("/auth/logout", Map.of(), String.class));
        responses.add(api.logoutWithCookie("este-token-nunca-existio"));
        responses.add(api.logoutWithCookie("a".repeat(4000)));
        responses.add(api.logoutWithBody(""));
        responses.add(api.logoutWithBody("   "));
        responses.add(api.logoutWithBody("' OR '1'='1"));
        responses.add(api.logoutWithBody("a".repeat(200_000)));

        for (ResponseEntity<String> response : responses) {
            assertThat(response.getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
            assertCookieCleared(response);
        }
    }

    @Test
    void borde_unTokenVencidoTambienEs204() {
        AuthTokens tokens = api.registerNew();
        jdbc.update("UPDATE refresh_tokens SET expires_at = now() - interval '1 day' WHERE token_hash = ?", hash(tokens.refreshToken()));

        assertThat(api.logoutWithBody(tokens.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
    }

    @Test
    void borde_noExigeAccessTokenYLoIgnoraSiLlegaInvalido() {
        AuthTokens tokens = api.registerNew();
        HttpHeaders headers = new HttpHeaders();
        headers.add(HttpHeaders.COOKIE, "refresh_token=" + tokens.refreshToken());
        headers.setBearerAuth("esto.no.es.un.jwt");
        headers.add("X-User-Role", "ADMIN"); // identidad falsa: aquí no se mira
        headers.add("X-User-Id", "no-es-un-uuid");

        ResponseEntity<String> response = http.exchange("/auth/logout", HttpMethod.POST, new HttpEntity<>(headers), String.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(api.refreshWithBody(tokens.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void borde_jsonMalformadoEs400ProblemJsonYNoCierraNada() {
        AuthTokens tokens = api.registerNew();
        HttpHeaders json = new HttpHeaders();
        json.setContentType(MediaType.APPLICATION_JSON);
        json.add(HttpHeaders.COOKIE, "refresh_token=" + tokens.refreshToken());

        ResponseEntity<String> response = http.exchange("/auth/logout", HttpMethod.POST,
                new HttpEntity<>("{\"refreshToken\":", json), String.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getHeaders().getContentType().toString()).contains("problem+json");
        assertThat(api.refreshWithBody(tokens.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.OK); // sigue viva
    }

    @Test
    void concurrencia_variosLogoutsSimultaneosDelMismoTokenSon204YDejanLaFamiliaRevocada() throws Exception {
        AuthTokens tokens = api.registerNew();
        int threads = 6;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CyclicBarrier startTogether = new CyclicBarrier(threads);
        try {
            List<Future<Integer>> futures = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                futures.add(pool.submit(() -> {
                    startTogether.await();
                    return api.logoutWithCookie(tokens.refreshToken()).getStatusCode().value();
                }));
            }
            for (Future<Integer> f : futures) assertThat(f.get()).isEqualTo(204);

            assertThat(unrevokedIn(familyOf(tokens.refreshToken()))).isZero();
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void concurrencia_logoutYRefreshSimultaneosDejanSiempreLaFamiliaRevocada() throws Exception {
        for (int round = 0; round < 5; round++) {
            AuthTokens tokens = api.registerNew();
            ExecutorService pool = Executors.newFixedThreadPool(2);
            CyclicBarrier startTogether = new CyclicBarrier(2);
            try {
                Future<Integer> logout = pool.submit(() -> {
                    startTogether.await();
                    return api.logoutWithCookie(tokens.refreshToken()).getStatusCode().value();
                });
                Future<Integer> refresh = pool.submit(() -> {
                    startTogether.await();
                    return api.refreshWithCookie(tokens.refreshToken()).getStatusCode().value();
                });

                assertThat(logout.get()).isEqualTo(204);
                assertThat(refresh.get()).isIn(200, 401); // gana el refresh y luego el logout lo revoca, o al revés
                // el hijo que el refresh haya podido emitir también queda revocado: no sobrevive ninguna sesión
                assertThat(unrevokedIn(familyOf(tokens.refreshToken()))).isZero();
            } finally {
                pool.shutdownNow();
            }
        }
    }

    @Test
    void OpenAPI_documentaElLogoutConSusCodigosYLaCookie() throws Exception {
        JsonNode logout = AuthApi.JSON.readTree(http.getForObject("/v3/api-docs", String.class)).at("/paths/~1auth~1logout/post");

        assertThat(logout.isMissingNode()).isFalse();
        assertThat(logout.at("/summary").asText()).contains("US-AUTH-04");
        assertThat(logout.at("/responses/204/headers").has("Set-Cookie")).isTrue();
        assertThat(logout.at("/responses/400/content").has("application/problem+json")).isTrue();
        assertThat(logout.at("/parameters/0/in").asText()).isEqualTo("cookie");
        assertThat(logout.at("/parameters/0/name").asText()).isEqualTo("refresh_token");
        assertThat(logout.at("/requestBody/required").asBoolean(false)).isFalse();
    }
}
