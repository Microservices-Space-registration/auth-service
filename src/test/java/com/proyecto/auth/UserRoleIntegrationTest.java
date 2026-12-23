package com.proyecto.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.proyecto.auth.service.AuthTokens;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;

class UserRoleIntegrationTest extends IntegrationTestBase {

    @Autowired TestRestTemplate http;
    @Autowired JdbcTemplate jdbc;
    @Autowired DataSource dataSource;
    AuthApi api;

    @BeforeEach
    void setUp() {
        api = new AuthApi(http);
    }

    private static UUID idOf(AuthTokens tokens) {
        return UUID.fromString(AuthApi.claims(tokens.accessToken()).getSubject());
    }

    private static String roleClaim(String accessToken) {
        return AuthApi.claims(accessToken).get("role", String.class);
    }

    private String roleInDb(UUID id) {
        return jdbc.queryForObject("SELECT role FROM users WHERE id = ?", String.class, id);
    }

    private static void assertProblem(ResponseEntity<String> response, HttpStatus status) {
        assertThat(response.getStatusCode()).isEqualTo(status);
        assertThat(response.getHeaders().getContentType()).isNotNull();
        assertThat(response.getHeaders().getContentType().isCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON)).isTrue();
    }

    @Test
    void US_AUTH_05_CA1_unAdminPromueveAUnUserYElRolLlegaALosProximosTokens() throws Exception {
        String email = AuthApi.uniqueEmail();
        AuthTokens before = api.register(email, "Segura123").getBody();
        UUID id = idOf(before);
        assertThat(roleClaim(before.accessToken())).isEqualTo("USER");

        ResponseEntity<String> response = api.changeRoleAsAdmin(id, "ADMIN");

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        JsonNode body = AuthApi.json(response);
        assertThat(body.get("id").asText()).isEqualTo(id.toString());
        assertThat(body.get("email").asText()).isEqualTo(email);
        assertThat(body.get("role").asText()).isEqualTo("ADMIN");
        assertThat(body.size()).isEqualTo(3);
        assertThat(roleInDb(id)).isEqualTo("ADMIN");
        assertThat(roleClaim(api.loginOk(email, "Segura123").accessToken())).isEqualTo("ADMIN");
        assertThat(roleClaim(api.refreshOk(before.refreshToken()).accessToken())).isEqualTo("ADMIN"); // la sesión que ya tenía
    }

    @Test
    void borde_elAccessTokenQueYaTeniaConservaElRolAnteriorHastaQueVence() {
        AuthTokens before = api.registerNew();

        api.changeRoleAsAdmin(idOf(before), "ADMIN");

        assertThat(roleClaim(before.accessToken())).isEqualTo("USER"); // RN-AUTH-10: ventana de hasta 15 minutos, documentada
    }

    @Test
    void US_AUTH_05_CA1_quitarElRolAdminDejaUserEnLosProximosTokens() throws Exception {
        String email = AuthApi.uniqueEmail();
        UUID id = idOf(api.register(email, "Segura123").getBody());
        api.changeRoleAsAdmin(id, "ADMIN");

        ResponseEntity<String> response = api.changeRoleAsAdmin(id, "USER");

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(AuthApi.json(response).get("role").asText()).isEqualTo("USER");
        assertThat(roleClaim(api.loginOk(email, "Segura123").accessToken())).isEqualTo("USER");
    }

    @ParameterizedTest
    @ValueSource(strings = {"USER", "ADMIN"})
    void borde_ponerElRolQueYaTieneEs200YNoCambiaNada(String role) {
        UUID id = idOf(api.registerNew());
        api.changeRoleAsAdmin(id, role);

        ResponseEntity<String> again = api.changeRoleAsAdmin(id, role);

        assertThat(again.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(roleInDb(id)).isEqualTo(role);
    }

    @Test
    void borde_cambiarElRolNoTocaLosDemasDatosDeLaCuenta() {
        UUID id = idOf(api.registerNew());
        Map<String, Object> before = jdbc.queryForMap("SELECT email, password_hash, failed_attempts, locked_until, created_at FROM users WHERE id = ?", id);

        api.changeRoleAsAdmin(id, "ADMIN");

        assertThat(jdbc.queryForMap("SELECT email, password_hash, failed_attempts, locked_until, created_at FROM users WHERE id = ?", id))
                .isEqualTo(before);
    }

    @Test
    void borde_unAdminPuedeQuitarseElRolASiMismo() {
        UUID id = idOf(api.registerNew());
        api.changeRoleAsAdmin(id, "ADMIN");

        ResponseEntity<String> response = api.changeRole(id.toString(), "ADMIN", id.toString(), "{\"role\":\"USER\"}");

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(roleInDb(id)).isEqualTo("USER");
    }

    // --- CA-2: un USER no puede ---

    @Test
    void US_AUTH_05_CA2_unUserRecibe403YNadaCambia() {
        UUID target = idOf(api.registerNew());

        ResponseEntity<String> response = api.changeRole(UUID.randomUUID().toString(), "USER", target.toString(), "{\"role\":\"ADMIN\"}");

        assertProblem(response, HttpStatus.FORBIDDEN);
        assertThat(roleInDb(target)).isEqualTo("USER");
    }

    @Test
    void US_AUTH_05_CA2_unUserNoPuedePromoverseASiMismo() {
        UUID self = idOf(api.registerNew());

        ResponseEntity<String> response = api.changeRole(self.toString(), "USER", self.toString(), "{\"role\":\"ADMIN\"}");

        assertProblem(response, HttpStatus.FORBIDDEN);
        assertThat(roleInDb(self)).isEqualTo("USER");
    }

    @Test
    void US_AUTH_05_CA2_unAdminQueYaNoLoEsEnLaBaseSeguiriaPasandoSiElGatewayLoDejaPasar() {
        // RN-AUTH-10: el rol de quien llama es el de la cabecera; la ventana la cierra el vencimiento del access token (15 min)
        UUID demoted = idOf(api.registerNew());
        UUID target = idOf(api.registerNew());

        ResponseEntity<String> response = api.changeRole(demoted.toString(), "ADMIN", target.toString(), "{\"role\":\"ADMIN\"}");

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    // --- CA-3: usuario inexistente ---

    @Test
    void US_AUTH_05_CA3_unIdInexistenteEs404ProblemJson() {
        ResponseEntity<String> response = api.changeRoleAsAdmin(UUID.randomUUID(), "ADMIN");

        assertProblem(response, HttpStatus.NOT_FOUND);
    }

    @Test
    void borde_unUserNoPuedeAveriguarQueIdsExistenElMismo403ParaAmbos() throws Exception {
        UUID existing = idOf(api.registerNew());
        UUID unknown = UUID.randomUUID();

        ResponseEntity<String> forExisting = api.changeRole(UUID.randomUUID().toString(), "USER", existing.toString(), "{\"role\":\"ADMIN\"}");
        ResponseEntity<String> forUnknown = api.changeRole(UUID.randomUUID().toString(), "USER", unknown.toString(), "{\"role\":\"ADMIN\"}");

        assertProblem(forExisting, HttpStatus.FORBIDDEN);
        assertProblem(forUnknown, HttpStatus.FORBIDDEN);
        for (String field : new String[] {"type", "title", "status", "detail"}) {
            assertThat(AuthApi.json(forExisting).get(field)).isEqualTo(AuthApi.json(forUnknown).get(field));
        }
    }

    // --- sin identidad y datos inválidos ---

    @Test
    void sinCabecerasDeIdentidadEs401ProblemJsonYNadaCambia() {
        UUID target = idOf(api.registerNew());

        assertProblem(api.changeRole(null, null, target.toString(), "{\"role\":\"ADMIN\"}"), HttpStatus.UNAUTHORIZED);
        assertProblem(api.changeRole(UUID.randomUUID().toString(), null, target.toString(), "{\"role\":\"ADMIN\"}"), HttpStatus.UNAUTHORIZED);
        assertProblem(api.changeRole(null, "ADMIN", target.toString(), "{\"role\":\"ADMIN\"}"), HttpStatus.UNAUTHORIZED);
        assertThat(roleInDb(target)).isEqualTo("USER");
    }

    @ParameterizedTest
    @ValueSource(strings = {"no-es-uuid", "123", "admin", "ROOT"})
    void cabecerasInvalidasSonUn401(String garbage) {
        UUID target = idOf(api.registerNew());

        assertProblem(api.changeRole(garbage, "ADMIN", target.toString(), "{\"role\":\"ADMIN\"}"), HttpStatus.UNAUTHORIZED);
        assertProblem(api.changeRole(UUID.randomUUID().toString(), garbage, target.toString(), "{\"role\":\"ADMIN\"}"), HttpStatus.UNAUTHORIZED);
        assertThat(roleInDb(target)).isEqualTo("USER");
    }

    @Test
    void unIdQueNoEsUuidEs400ConElDetalleDelCampo() throws Exception {
        ResponseEntity<String> response = api.changeRole(UUID.randomUUID().toString(), "ADMIN", "no-es-uuid", "{\"role\":\"ADMIN\"}");

        assertProblem(response, HttpStatus.BAD_REQUEST);
        assertThat(AuthApi.json(response).at("/errors/id").asText()).isEqualTo("tiene un formato inválido");
        assertThat(AuthApi.json(response).at("/detail").asText()).doesNotContain("no-es-uuid");
    }

    @ParameterizedTest
    @ValueSource(strings = {"SUPERADMIN", "admin", "", "  ", "USER,ADMIN"})
    void unRolInvalidoEs400ConElDetalleDelCampoYNadaCambia(String role) throws Exception {
        UUID target = idOf(api.registerNew());

        ResponseEntity<String> response = api.changeRoleAsAdmin(target, role);

        assertProblem(response, HttpStatus.BAD_REQUEST);
        assertThat(AuthApi.json(response).at("/errors/role").asText()).isEqualTo("debe ser USER o ADMIN");
        assertThat(roleInDb(target)).isEqualTo("USER");
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "", "null", "[]", "{\"role\":"})
    void sinRolOConUnCuerpoRotoEs400(String body) {
        UUID target = idOf(api.registerNew());

        ResponseEntity<String> response = api.changeRole(UUID.randomUUID().toString(), "ADMIN", target.toString(), body);

        assertProblem(response, HttpStatus.BAD_REQUEST);
        assertThat(roleInDb(target)).isEqualTo("USER");
    }

    // --- concurrencia ---

    @Test
    void concurrencia_cambiarElRolNoPisaLosFallosDeLoginQueSeGuardanAlMismoTiempo() throws Exception {
        UUID id = idOf(api.registerNew());
        api.changeRoleAsAdmin(idOf(api.registerNew()), "ADMIN"); // calienta el servidor para que la petición de abajo no tarde
        try (Connection login = dataSource.getConnection()) {
            login.setAutoCommit(false);
            // Un login en curso: tiene la fila bloqueada y todavía no ha guardado su fallo
            try (PreparedStatement lock = login.prepareStatement("SELECT 1 FROM users WHERE id = ? FOR UPDATE")) {
                lock.setObject(1, id);
                lock.executeQuery();
            }

            CompletableFuture<ResponseEntity<String>> roleChange = CompletableFuture.supplyAsync(() -> api.changeRoleAsAdmin(id, "ADMIN"));
            Thread.sleep(1500); // la petición ya leyó (o espera) la fila antes de que el login guarde su fallo

            try (PreparedStatement save = login.prepareStatement("UPDATE users SET failed_attempts = 3 WHERE id = ?")) {
                save.setObject(1, id);
                save.executeUpdate();
            }
            login.commit();

            assertThat(roleChange.get(20, TimeUnit.SECONDS).getStatusCode()).isEqualTo(HttpStatus.OK);
        }

        assertThat(roleInDb(id)).isEqualTo("ADMIN");
        assertThat(jdbc.queryForObject("SELECT failed_attempts FROM users WHERE id = ?", Integer.class, id)).isEqualTo(3);
    }

    // --- OpenAPI ---

    @Test
    void OpenAPI_documentaElEndpointDeRolesConSusCodigosYLaSeguridadBearer() throws Exception {
        JsonNode doc = AuthApi.JSON.readTree(http.getForObject("/v3/api-docs", String.class));
        JsonNode put = doc.at("/paths/~1auth~1users~1{id}~1role/put");

        assertThat(put.isMissingNode()).isFalse();
        assertThat(put.at("/summary").asText()).contains("US-AUTH-05");
        for (String code : new String[] {"200", "400", "401", "403", "404"}) {
            assertThat(put.at("/responses/" + code).isMissingNode()).as("respuesta " + code).isFalse();
        }
        for (String code : new String[] {"400", "401", "403", "404"}) {
            assertThat(put.at("/responses/" + code + "/content").has("application/problem+json")).as("problem+json en " + code).isTrue();
        }
        assertThat(put.at("/parameters")).hasSize(1); // solo {id}: la identidad del gateway no es un parámetro del cliente
        assertThat(put.at("/parameters/0/name").asText()).isEqualTo("id");
        assertThat(doc.at("/components/securitySchemes/bearer/scheme").asText()).isEqualTo("bearer");
        assertThat(doc.at("/components/securitySchemes/bearer/bearerFormat").asText()).isEqualTo("JWT");
        assertThat(doc.at("/security/0").has("bearer")).isTrue(); // global: este endpoint exige token
        assertThat(put.has("security")).isFalse();
        assertThat(doc.at("/components/schemas/ChangeRoleRequest/properties/role/enum")).hasSize(2);
    }

    @ParameterizedTest
    @ValueSource(strings = {"register", "login", "refresh", "logout"})
    void OpenAPI_losEndpointsSinTokenQuitanLaSeguridadGlobal(String operation) throws Exception {
        JsonNode doc = AuthApi.JSON.readTree(http.getForObject("/v3/api-docs", String.class));

        JsonNode security = doc.at("/paths/~1auth~1" + operation + "/post/security");

        assertThat(security.isArray()).as("security de " + operation).isTrue();
        assertThat(security).isEmpty();
    }
}
