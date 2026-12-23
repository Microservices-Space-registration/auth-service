package com.proyecto.auth.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Cookie del refresh token (ADR-0008). {@code secure} es {@code true} salvo que se diga lo contrario
 * (COOKIE_SECURE=false en el compose de desarrollo sobre http); {@code path} debe coincidir con la ruta pública
 * del gateway, porque el navegador solo envía la cookie a las rutas que empiezan así.
 */
@ConfigurationProperties("auth.cookie")
public record CookieProperties(@DefaultValue("true") boolean secure, @DefaultValue("/api/auth") String path) {
}
