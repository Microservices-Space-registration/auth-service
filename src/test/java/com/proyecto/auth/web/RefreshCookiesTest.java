package com.proyecto.auth.web;

import static org.assertj.core.api.Assertions.assertThat;

import com.proyecto.auth.config.CookieProperties;
import com.proyecto.auth.config.JwtProperties;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;

class RefreshCookiesTest {

    private static final JwtProperties JWT = new JwtProperties(null, Duration.ofMinutes(15), Duration.ofDays(7));

    private static RefreshCookies cookies(boolean secure, String path) {
        return new RefreshCookies(new CookieProperties(secure, path), JWT);
    }

    @Nested
    class Emitir {

        @Test
        void US_AUTH_03_esHttpOnlySameSiteStrictConPathYMaxAgeDeSieteDias() {
            String header = cookies(true, "/api/auth").issue("abc-DEF_123");

            assertThat(header).startsWith("refresh_token=abc-DEF_123;")
                    .contains("; HttpOnly", "; SameSite=Strict", "; Path=/api/auth", "; Max-Age=604800", "; Secure");
        }

        @ParameterizedTest
        @ValueSource(booleans = {true, false})
        void secureSigueALaConfiguracion(boolean secure) {
            String header = cookies(secure, "/api/auth").issue("abc");

            assertThat(header.contains("; Secure")).isEqualTo(secure);
            assertThat(header).contains("HttpOnly", "SameSite=Strict"); // esos dos no dependen de la configuración
        }

        @Test
        void elPathEsConfigurable() {
            assertThat(cookies(true, "/auth").issue("abc")).contains("; Path=/auth").doesNotContain("/api/auth");
        }

        @Test
        void elMaxAgeSigueAlTiempoDeVidaDelRefreshToken() {
            RefreshCookies oneDay = new RefreshCookies(new CookieProperties(true, "/api/auth"),
                    new JwtProperties(null, Duration.ofMinutes(15), Duration.ofDays(1)));

            assertThat(oneDay.issue("abc")).contains("Max-Age=86400");
        }
    }

    @Nested
    class Borrar {

        @Test
        void US_AUTH_04_vaciaLaCookieYLaVenceConLosMismosAtributos() {
            String header = cookies(true, "/api/auth").clear();

            assertThat(header).startsWith("refresh_token=;")
                    .contains("; Max-Age=0", "; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
                    .contains("; HttpOnly", "; SameSite=Strict", "; Path=/api/auth", "; Secure");
        }

        @Test
        void conSecureDesactivadoYPathPropioBorraLaMismaCookie() {
            String header = cookies(false, "/auth").clear();

            assertThat(header).contains("; Max-Age=0", "; Path=/auth").doesNotContain("Secure");
        }
    }

    @Nested
    class TokenDeLaPeticion {

        @ParameterizedTest
        @CsvSource(nullValues = "NULL", value = {
                "de-la-cookie, del-cuerpo, de-la-cookie",    // manda la cookie
                "de-la-cookie, NULL,       de-la-cookie",
                "NULL,         del-cuerpo, del-cuerpo",      // sin cookie, el cuerpo
                "'',           del-cuerpo, del-cuerpo",      // cookie vacía = ausente
                "'   ',        del-cuerpo, del-cuerpo",
                "NULL,         NULL,       NULL",
                "NULL,         '',         ''"})
        void laCookieTienePrioridadSobreElCuerpo(String cookie, String body, String expected) {
            assertThat(RefreshCookies.tokenFrom(cookie, new RefreshRequest(body))).isEqualTo(expected);
        }

        @Test
        void sinCuerpoYSinCookieNoHayToken() {
            assertThat(RefreshCookies.tokenFrom(null, null)).isNull();
            assertThat(RefreshCookies.tokenFrom("de-la-cookie", null)).isEqualTo("de-la-cookie");
        }
    }

    @Nested
    class Configuracion {

        private CookieProperties bind(Map<String, String> properties) {
            return new Binder(new MapConfigurationPropertySource(properties)).bindOrCreate("auth.cookie", CookieProperties.class);
        }

        @Test
        void sinConfiguracionEsSecureYUsaLaRutaDelGateway() {
            CookieProperties defaults = bind(Map.of());

            assertThat(defaults.secure()).isTrue();
            assertThat(defaults.path()).isEqualTo("/api/auth");
        }

        @Test
        void sePuedeDesactivarSecureYCambiarElPath() {
            CookieProperties custom = bind(Map.of("auth.cookie.secure", "false", "auth.cookie.path", "/auth"));

            assertThat(custom.secure()).isFalse();
            assertThat(custom.path()).isEqualTo("/auth");
        }
    }
}
