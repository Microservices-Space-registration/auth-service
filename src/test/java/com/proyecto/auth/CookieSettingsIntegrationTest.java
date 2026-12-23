package com.proyecto.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.proyecto.auth.service.AuthTokens;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.ResponseEntity;
import org.springframework.test.context.TestPropertySource;

/** COOKIE_SECURE=false y un Path propio llegan a la cookie real (el resto de pruebas usa los valores por defecto). */
@TestPropertySource(properties = {"auth.cookie.secure=false", "auth.cookie.path=/auth"})
class CookieSettingsIntegrationTest extends IntegrationTestBase {

    @Autowired TestRestTemplate http;

    @Test
    void conSecureDesactivadoYPathPropioLaCookieLoReflejaYConservaHttpOnlyYSameSite() {
        ResponseEntity<AuthTokens> response = new AuthApi(http).register(AuthApi.uniqueEmail(), "Segura123");

        assertThat(AuthApi.setCookie(response))
                .contains("; Path=/auth", "; HttpOnly", "; SameSite=Strict", "; Max-Age=604800")
                .doesNotContain("Secure")
                .doesNotContain("/api/auth");
    }
}
