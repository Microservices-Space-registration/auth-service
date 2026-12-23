package com.proyecto.auth.web;

import com.proyecto.auth.config.CookieProperties;
import com.proyecto.auth.config.JwtProperties;
import java.time.Duration;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/** La cookie {@code refresh_token} (ADR-0008): HttpOnly, SameSite=Strict y vida igual a la del refresh token. */
@Component
public class RefreshCookies {

    public static final String NAME = "refresh_token";

    private final CookieProperties properties;
    private final Duration maxAge;

    public RefreshCookies(CookieProperties properties, JwtProperties jwt) {
        this.properties = properties;
        this.maxAge = jwt.refreshTtl();
    }

    /** Valor de la cabecera Set-Cookie con el refresh token recién emitido. */
    public String issue(String refreshToken) {
        return build(refreshToken, maxAge);
    }

    /** Misma cookie vacía y ya vencida: con los mismos Path y atributos el navegador la borra. */
    public String clear() {
        return build("", Duration.ZERO);
    }

    /** Si llegan cookie y cuerpo manda la cookie; una cookie vacía cuenta como ausente. */
    public static String tokenFrom(String cookie, RefreshRequest body) {
        if (StringUtils.hasText(cookie)) {
            return cookie;
        }
        return body == null ? null : body.refreshToken();
    }

    private String build(String value, Duration age) {
        return ResponseCookie.from(NAME, value)
                .httpOnly(true)
                .secure(properties.secure())
                .sameSite("Strict")
                .path(properties.path())
                .maxAge(age)
                .build()
                .toString();
    }
}
