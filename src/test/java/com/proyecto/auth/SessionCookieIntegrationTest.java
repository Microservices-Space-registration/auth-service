package com.proyecto.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.proyecto.auth.service.AuthTokens;
import com.proyecto.auth.service.RefreshTokenService;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;

/** ADR-0008: la sesión viaja también en la cookie refresh_token (HttpOnly, SameSite=Strict, Path=/api/auth, Secure). */
class SessionCookieIntegrationTest extends IntegrationTestBase {

    @Autowired TestRestTemplate http;
    @Autowired JdbcTemplate jdbc;
    AuthApi api;

    @BeforeEach
    void setUp() {
        api = new AuthApi(http);
    }

    private static void assertSessionCookie(ResponseEntity<?> response, String expectedValue) {
        String cookie = AuthApi.setCookie(response);
        assertThat(cookie).startsWith("refresh_token=" + expectedValue + ";")
                .contains("; Max-Age=604800", "; Path=/api/auth", "; Secure", "; HttpOnly", "; SameSite=Strict");
    }

    private int unrevokedIn(String rawToken) {
        return jdbc.queryForObject("""
                SELECT count(*) FROM refresh_tokens
                WHERE revoked_at IS NULL AND family_id = (SELECT family_id FROM refresh_tokens WHERE token_hash = ?)""",
                Integer.class, RefreshTokenService.hash(rawToken));
    }

    @Test
    void registroPoneLaCookieConElMismoTokenQueElJson() {
        ResponseEntity<AuthTokens> response = api.register(AuthApi.uniqueEmail(), "Segura123");

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        assertSessionCookie(response, response.getBody().refreshToken());
    }

    @Test
    void loginPoneLaCookieConElMismoTokenQueElJson() {
        String email = AuthApi.uniqueEmail();
        api.register(email, "Segura123");

        ResponseEntity<AuthTokens> response = http.postForEntity("/auth/login",
                Map.of("email", email, "password", "Segura123"), AuthTokens.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertSessionCookie(response, response.getBody().refreshToken());
    }

    @Test
    void US_AUTH_03_elNavegadorRenuevaSoloConLaCookieYRecibeLaCookieNueva() throws Exception {
        AuthTokens first = api.registerNew();

        ResponseEntity<String> response = api.refreshWithCookie(first.refreshToken());

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        AuthTokens second = AuthApi.JSON.readValue(response.getBody(), AuthTokens.class);
        assertThat(second.refreshToken()).isNotEqualTo(first.refreshToken());
        assertSessionCookie(response, second.refreshToken()); // la cookie rotó junto con el token
        // reusar la cookie vieja es reutilización: 401 y la familia entera (también la cookie nueva) queda revocada
        assertThat(api.refreshWithCookie(first.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(unrevokedIn(second.refreshToken())).isZero();
        assertThat(api.refreshWithCookie(second.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void borde_siLlegaCookieYCuerpoManadaLaCookieYElTokenDelCuerpoNoSeGasta() {
        AuthTokens bodySession = api.registerNew();
        AuthTokens cookieSession = api.registerNew();

        ResponseEntity<String> response = api.refreshWithCookieAndBody(cookieSession.refreshToken(), bodySession.refreshToken());

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(jdbc.queryForObject("SELECT used_at IS NULL FROM refresh_tokens WHERE token_hash = ?", Boolean.class,
                RefreshTokenService.hash(bodySession.refreshToken()))).isTrue();
        assertThat(jdbc.queryForObject("SELECT used_at IS NOT NULL FROM refresh_tokens WHERE token_hash = ?", Boolean.class,
                RefreshTokenService.hash(cookieSession.refreshToken()))).isTrue();
    }

    @Test
    void borde_unaCookieInvalidaNoCaeAlCuerpoValidoSinoQueEs401() {
        AuthTokens valid = api.registerNew();

        ResponseEntity<String> response = api.refreshWithCookieAndBody("cookie-que-no-existe", valid.refreshToken());

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(AuthApi.setCookie(response)).isNull();
        assertThat(api.refreshWithBody(valid.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.OK); // sigue vigente
    }

    @Test
    void borde_unaCookieVaciaSeIgnoraYSeUsaElCuerpo() {
        AuthTokens valid = api.registerNew();

        assertThat(api.refreshWithCookieAndBody("", valid.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void borde_sinCookieNiCuerpoEs401SinCookieNueva() {
        ResponseEntity<String> response = http.postForEntity("/auth/refresh", null, String.class);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(AuthApi.setCookie(response)).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {"''", "ñandú", "a%20b", "x\\\\y", "0", "-", "eyJhbGciOiJub25lIn0.e30."})
    void borde_unaCookieConBasuraEs401(String junk) {
        assertThat(api.refreshWithCookie(junk).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void borde_unaCookieMuyLargaEs401SinErrorDeServidor() {
        assertThat(api.refreshWithCookie("a".repeat(4000)).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void OpenAPI_documentaLaCookieElCuerpoAlternoYLaCabeceraSetCookie() throws Exception {
        JsonNode refresh = AuthApi.JSON.readTree(http.getForObject("/v3/api-docs", String.class))
                .at("/paths/~1auth~1refresh/post");

        JsonNode cookieParam = refresh.get("parameters").get(0);
        assertThat(cookieParam.get("in").asText()).isEqualTo("cookie");
        assertThat(cookieParam.get("name").asText()).isEqualTo("refresh_token");
        assertThat(cookieParam.path("required").asBoolean(false)).isFalse();
        assertThat(refresh.at("/requestBody/required").asBoolean(false)).isFalse(); // en OpenAPI, ausente = opcional
        assertThat(refresh.at("/requestBody/content").has("application/json")).isTrue();
        assertThat(refresh.at("/responses/200/headers").has("Set-Cookie")).isTrue();
        assertThat(refresh.at("/responses/401/content").has("application/problem+json")).isTrue();
        assertThat(refresh.at("/responses/400/content").has("application/problem+json")).isTrue();
    }
}
