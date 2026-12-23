package com.proyecto.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.proyecto.auth.service.AuthTokens;
import java.util.Map;
import java.util.UUID;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

/** Llamadas HTTP de las pruebas de integración, para no repetirlas en cada clase. */
final class AuthApi {

    static final ObjectMapper JSON = new ObjectMapper();

    private final TestRestTemplate http;

    AuthApi(TestRestTemplate http) {
        this.http = http;
    }

    static String uniqueEmail() {
        return "u" + UUID.randomUUID().toString().substring(0, 8) + "@mail.com";
    }

    ResponseEntity<AuthTokens> register(String email, String password) {
        return http.postForEntity("/auth/register", Map.of("email", email, "password", password), AuthTokens.class);
    }

    /** Registra una cuenta nueva (rol USER) y devuelve su sesión. */
    AuthTokens registerNew() {
        ResponseEntity<AuthTokens> response = register(uniqueEmail(), "Segura123");
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        return response.getBody();
    }

    ResponseEntity<String> refreshWithBody(String refreshToken) {
        return http.postForEntity("/auth/refresh", Map.of("refreshToken", refreshToken), String.class);
    }

    /** Renueva con el cuerpo y espera 200. */
    AuthTokens refreshOk(String refreshToken) throws Exception {
        ResponseEntity<String> response = refreshWithBody(refreshToken);
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        return JSON.readValue(response.getBody(), AuthTokens.class);
    }

    static JsonNode json(ResponseEntity<String> response) throws Exception {
        return JSON.readTree(response.getBody());
    }
}
