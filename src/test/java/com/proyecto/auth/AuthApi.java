package com.proyecto.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.proyecto.auth.service.AuthTokens;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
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

    /** Como un navegador: sin cuerpo, solo la cookie. */
    ResponseEntity<String> refreshWithCookie(String cookieValue) {
        HttpHeaders headers = new HttpHeaders();
        headers.add(HttpHeaders.COOKIE, "refresh_token=" + cookieValue);
        return http.exchange("/auth/refresh", HttpMethod.POST, new HttpEntity<>(headers), String.class);
    }

    ResponseEntity<String> refreshWithCookieAndBody(String cookieValue, String bodyToken) {
        HttpHeaders headers = new HttpHeaders();
        headers.add(HttpHeaders.COOKIE, "refresh_token=" + cookieValue);
        headers.setContentType(MediaType.APPLICATION_JSON);
        return http.exchange("/auth/refresh", HttpMethod.POST,
                new HttpEntity<>(Map.of("refreshToken", bodyToken), headers), String.class);
    }

    ResponseEntity<String> logoutWithCookie(String cookieValue) {
        HttpHeaders headers = new HttpHeaders();
        headers.add(HttpHeaders.COOKIE, "refresh_token=" + cookieValue);
        return http.exchange("/auth/logout", HttpMethod.POST, new HttpEntity<>(headers), String.class);
    }

    ResponseEntity<String> logoutWithBody(String refreshToken) {
        return http.postForEntity("/auth/logout", Map.of("refreshToken", refreshToken), String.class);
    }

    /** El valor de la cookie {@code refresh_token} que puso el servidor, o null si no puso ninguna. */
    static String cookieValue(ResponseEntity<?> response) {
        String header = setCookie(response);
        return header == null ? null : header.substring("refresh_token=".length(), header.indexOf(';'));
    }

    /** La cabecera Set-Cookie completa, o null si no hay (falla si hay más de una). */
    static String setCookie(ResponseEntity<?> response) {
        List<String> cookies = response.getHeaders().get(HttpHeaders.SET_COOKIE);
        if (cookies == null) {
            return null;
        }
        assertThat(cookies).hasSize(1);
        assertThat(cookies.get(0)).startsWith("refresh_token=");
        return cookies.get(0);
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

    static Claims claims(String accessToken) {
        return Jwts.parser().verifyWith(TestKeys.VALID.getPublic()).build().parseSignedClaims(accessToken).getPayload();
    }

    /** PUT /auth/users/{id}/role con las cabeceras de identidad que pondría el gateway (null = no se envía). */
    ResponseEntity<String> changeRole(String callerId, String callerRole, String targetId, String body) {
        HttpHeaders headers = new HttpHeaders();
        if (callerId != null) {
            headers.add("X-User-Id", callerId);
        }
        if (callerRole != null) {
            headers.add("X-User-Role", callerRole);
        }
        headers.setContentType(MediaType.APPLICATION_JSON);
        return http.exchange("/auth/users/" + targetId + "/role", HttpMethod.PUT, new HttpEntity<>(body, headers), String.class);
    }

    /** Un ADMIN cualquiera pide cambiar el rol de {@code target}. */
    ResponseEntity<String> changeRoleAsAdmin(UUID target, String role) {
        return changeRole(UUID.randomUUID().toString(), "ADMIN", target.toString(), "{\"role\":\"" + role + "\"}");
    }

    AuthTokens loginOk(String email, String password) throws Exception {
        ResponseEntity<String> response = http.postForEntity("/auth/login", Map.of("email", email, "password", password), String.class);
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        return JSON.readValue(response.getBody(), AuthTokens.class);
    }
}
