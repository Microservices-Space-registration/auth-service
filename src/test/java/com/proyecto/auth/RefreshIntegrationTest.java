package com.proyecto.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.proyecto.auth.service.AuthTokens;
import com.proyecto.auth.service.RefreshTokenService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;

class RefreshIntegrationTest extends IntegrationTestBase {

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

    private int count(String sql, Object... args) {
        return jdbc.queryForObject(sql, Integer.class, args);
    }

    private int unrevokedIn(UUID family) {
        return count("SELECT count(*) FROM refresh_tokens WHERE family_id = ? AND revoked_at IS NULL", family);
    }

    private Claims claims(String accessToken) {
        return Jwts.parser().verifyWith(TestKeys.VALID.getPublic()).build().parseSignedClaims(accessToken).getPayload();
    }

    private UUID userIdOf(AuthTokens tokens) {
        return UUID.fromString(claims(tokens.accessToken()).getSubject());
    }

    @Test
    void US_AUTH_03_CA1_renuevaConRotacionYElTokenAnteriorQuedaInvalido() throws Exception {
        AuthTokens first = api.registerNew();

        ResponseEntity<String> response = api.refreshWithBody(first.refreshToken());

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        AuthTokens second = AuthApi.JSON.readValue(response.getBody(), AuthTokens.class);
        assertThat(second.accessToken()).isNotBlank(); // puede coincidir con el anterior si se emite en el mismo segundo
        assertThat(second.refreshToken()).isNotBlank().isNotEqualTo(first.refreshToken());
        assertThat(second.tokenType()).isEqualTo("Bearer");
        assertThat(second.expiresIn()).isEqualTo(900);
        Claims claims = claims(second.accessToken());
        assertThat(claims.getSubject()).isEqualTo(userIdOf(first).toString());
        assertThat(claims.getExpiration().getTime() - claims.getIssuedAt().getTime()).isEqualTo(15 * 60 * 1000);
        // el anterior queda marcado como usado y el nuevo pertenece a la misma familia
        assertThat(count("SELECT count(*) FROM refresh_tokens WHERE token_hash = ? AND used_at IS NOT NULL",
                hash(first.refreshToken()))).isEqualTo(1);
        assertThat(familyOf(second.refreshToken())).isEqualTo(familyOf(first.refreshToken()));
        assertThat(count("SELECT count(*) FROM refresh_tokens WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL",
                hash(second.refreshToken()))).isEqualTo(1);
        // y el anterior ya no sirve
        assertThat(api.refreshWithBody(first.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void US_AUTH_03_CA2_reutilizarUnTokenRotadoEs401YRevocaTodaLaFamiliaAunqueLaRespuestaSeaUnError() throws Exception {
        AuthTokens first = api.registerNew();
        AuthTokens second = api.refreshOk(first.refreshToken());
        UUID family = familyOf(first.refreshToken());
        assertThat(unrevokedIn(family)).isEqualTo(2); // antes de la reutilización nada está revocado

        ResponseEntity<String> reuse = api.refreshWithBody(first.refreshToken());

        assertThat(reuse.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(reuse.getHeaders().getContentType().toString()).contains("problem+json");
        // si la transacción hiciera rollback por el 401, esto seguiría en 2
        assertThat(unrevokedIn(family)).isZero();
        // el token legítimo más reciente cae con la familia
        assertThat(api.refreshWithBody(second.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void US_AUTH_03_CA2_unaFamiliaConVariosHijosSeRevocaEntera() throws Exception {
        AuthTokens a = api.registerNew();
        AuthTokens b = api.refreshOk(a.refreshToken());
        AuthTokens c = api.refreshOk(b.refreshToken());
        AuthTokens d = api.refreshOk(c.refreshToken());
        UUID family = familyOf(a.refreshToken());
        assertThat(count("SELECT count(*) FROM refresh_tokens WHERE family_id = ?", family)).isEqualTo(4);

        assertThat(api.refreshWithBody(b.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);

        assertThat(unrevokedIn(family)).isZero();
        assertThat(api.refreshWithBody(d.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void US_AUTH_03_CA2_laRevocacionNoTocaOtrasSesionesDelMismoUsuario() throws Exception {
        String email = AuthApi.uniqueEmail();
        AuthTokens registration = api.register(email, "Segura123").getBody();
        AuthTokens otherSession = AuthApi.JSON.readValue(
                http.postForEntity("/auth/login", Map.of("email", email, "password", "Segura123"), String.class).getBody(),
                AuthTokens.class);
        api.refreshOk(registration.refreshToken());

        assertThat(api.refreshWithBody(registration.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);

        assertThat(api.refreshOk(otherSession.refreshToken()).refreshToken()).isNotBlank();
    }

    @Test
    void US_AUTH_03_CA2_unTokenRevocadoTambienEs401() {
        AuthTokens tokens = api.registerNew();
        jdbc.update("UPDATE refresh_tokens SET revoked_at = now() WHERE token_hash = ?", hash(tokens.refreshToken()));

        assertThat(api.refreshWithBody(tokens.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void US_AUTH_03_CA3_inexistenteEs401() {
        assertThat(api.refreshWithBody("este-token-nunca-existio").getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void US_AUTH_03_CA3_vencidoEs401YNoSeGastaNiRevocaNada() {
        AuthTokens tokens = api.registerNew();
        jdbc.update("UPDATE refresh_tokens SET expires_at = now() - interval '1 second' WHERE token_hash = ?",
                hash(tokens.refreshToken()));

        assertThat(api.refreshWithBody(tokens.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);

        assertThat(count("SELECT count(*) FROM refresh_tokens WHERE token_hash = ? AND used_at IS NULL AND revoked_at IS NULL",
                hash(tokens.refreshToken()))).isEqualTo(1);
    }

    @Test
    void US_AUTH_03_CA3_todosLosRechazosSonIndistinguibles() throws Exception {
        AuthTokens used = api.registerNew();
        api.refreshOk(used.refreshToken());
        AuthTokens revoked = api.registerNew();
        jdbc.update("UPDATE refresh_tokens SET revoked_at = now() WHERE token_hash = ?", hash(revoked.refreshToken()));
        AuthTokens expired = api.registerNew();
        jdbc.update("UPDATE refresh_tokens SET expires_at = now() - interval '1 day' WHERE token_hash = ?",
                hash(expired.refreshToken()));

        JsonNode unknown = AuthApi.json(api.refreshWithBody("desconocido"));
        assertThat(unknown.get("status").asInt()).isEqualTo(401);
        assertThat(AuthApi.json(api.refreshWithBody(used.refreshToken()))).isEqualTo(unknown);
        assertThat(AuthApi.json(api.refreshWithBody(revoked.refreshToken()))).isEqualTo(unknown);
        assertThat(AuthApi.json(api.refreshWithBody(expired.refreshToken()))).isEqualTo(unknown);
        assertThat(AuthApi.json(api.refreshWithBody("   "))).isEqualTo(unknown);
    }

    @Test
    void US_AUTH_03_CA4_soloSeAlmacenaElHashDeCadaToken() throws Exception {
        AuthTokens first = api.registerNew();
        AuthTokens second = api.refreshOk(first.refreshToken());

        for (String raw : List.of(first.refreshToken(), second.refreshToken())) {
            assertThat(count("SELECT count(*) FROM refresh_tokens WHERE token_hash = ?", raw)).isZero();
            assertThat(count("SELECT count(*) FROM refresh_tokens WHERE token_hash = ? AND length(token_hash) = 64",
                    hash(raw))).isEqualTo(1);
        }
    }

    @Test
    void elAccessTokenNuevoLlevaElRolActualDeLaBaseYNoElDelAnterior() throws Exception {
        AuthTokens first = api.registerNew();
        assertThat(claims(first.accessToken()).get("role")).isEqualTo("USER");
        jdbc.update("UPDATE users SET role = 'ADMIN' WHERE id = ?", userIdOf(first));

        AuthTokens promoted = api.refreshOk(first.refreshToken());

        assertThat(claims(promoted.accessToken()).get("role")).isEqualTo("ADMIN");
        jdbc.update("UPDATE users SET role = 'USER' WHERE id = ?", userIdOf(first));
        assertThat(claims(api.refreshOk(promoted.refreshToken()).accessToken()).get("role")).isEqualTo("USER");
    }

    @Test
    void borde_unUsuarioBorradoYaNoPuedeRenovar() {
        AuthTokens tokens = api.registerNew();
        jdbc.update("DELETE FROM users WHERE id = ?", userIdOf(tokens)); // ON DELETE CASCADE borra sus tokens

        assertThat(api.refreshWithBody(tokens.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(count("SELECT count(*) FROM refresh_tokens WHERE token_hash = ?", hash(tokens.refreshToken()))).isZero();
    }

    @Test
    void borde_tokenYaUsadoHaceSegundosSigueSiendoReutilizacion() throws Exception {
        AuthTokens first = api.registerNew();
        AuthTokens second = api.refreshOk(first.refreshToken());
        // el cliente perdió la respuesta y reintenta enseguida con el token viejo: es indistinguible de un robo
        assertThat(api.refreshWithBody(first.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(api.refreshWithBody(second.refreshToken()).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @ParameterizedTest
    @ValueSource(ints = {2, 6})
    void concurrencia_refreshSimultaneosConElMismoTokenUnoGanaYLosDemasRevocanLaFamilia(int threads) throws Exception {
        for (int round = 0; round < 5; round++) {
            AuthTokens tokens = api.registerNew();
            ExecutorService pool = Executors.newFixedThreadPool(threads);
            CyclicBarrier startTogether = new CyclicBarrier(threads);
            try {
                List<Future<Integer>> futures = new ArrayList<>();
                for (int i = 0; i < threads; i++) {
                    futures.add(pool.submit(() -> {
                        startTogether.await();
                        return api.refreshWithBody(tokens.refreshToken()).getStatusCode().value();
                    }));
                }
                List<Integer> codes = new ArrayList<>();
                for (Future<Integer> f : futures) codes.add(f.get());

                assertThat(codes.stream().filter(c -> c == 200).count()).as("ganadores en %s", codes).isEqualTo(1);
                assertThat(codes.stream().filter(c -> c == 401).count()).as("perdedores en %s", codes).isEqualTo(threads - 1);
                UUID family = familyOf(tokens.refreshToken());
                // solo el ganador emitió un token nuevo: el original y uno más
                assertThat(count("SELECT count(*) FROM refresh_tokens WHERE family_id = ?", family)).isEqualTo(2);
                // los perdedores se trataron como reutilización: toda la familia, también el token del ganador
                assertThat(unrevokedIn(family)).isZero();
            } finally {
                pool.shutdownNow();
            }
        }
    }

    @Test
    void borde_cuerpoVacioOSinTokenEs401() {
        assertThat(http.postForEntity("/auth/refresh", null, String.class).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(http.postForEntity("/auth/refresh", Map.of(), String.class).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(api.refreshWithBody("").getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void borde_tokenConBasuraOMuyLargoEs401SinErrorDeServidor() {
        for (String garbage : List.of("' OR '1'='1", "../../etc/passwd", "ñandú\u0000💥", "a".repeat(200_000))) {
            assertThat(api.refreshWithBody(garbage).getStatusCode()).as("token %.20s", garbage).isEqualTo(HttpStatus.UNAUTHORIZED);
        }
    }

    @Test
    void borde_jsonMalformadoEs400YUnCuerpoQueNoEsJsonEs415() {
        HttpHeaders json = new HttpHeaders();
        json.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> malformed = http.exchange("/auth/refresh", HttpMethod.POST,
                new HttpEntity<>("{\"refreshToken\":", json), String.class);
        assertThat(malformed.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(malformed.getHeaders().getContentType().toString()).contains("problem+json");

        HttpHeaders text = new HttpHeaders();
        text.setContentType(MediaType.TEXT_PLAIN);
        assertThat(http.exchange("/auth/refresh", HttpMethod.POST, new HttpEntity<>("algo", text), String.class).getStatusCode())
                .isEqualTo(HttpStatus.UNSUPPORTED_MEDIA_TYPE);
    }

    @Test
    void OpenAPI_documentaElRefreshConSusCodigos() {
        String docs = http.getForObject("/v3/api-docs", String.class);

        assertThat(docs).contains("/auth/refresh");
        JsonNode responses = readTree(docs).at("/paths/~1auth~1refresh/post/responses");
        assertThat(responses.fieldNames()).toIterable().contains("200", "400", "401");
    }

    private static JsonNode readTree(String json) {
        try {
            return AuthApi.JSON.readTree(json);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
