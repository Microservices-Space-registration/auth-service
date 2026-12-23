package com.proyecto.auth.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** ADMIN inicial (RN-AUTH-03): variables de entorno ADMIN_EMAIL y ADMIN_PASSWORD; vacías = sin seed. */
@ConfigurationProperties("auth.admin")
public record AdminProperties(String email, String password) {

    @Override
    public String toString() { // la contraseña nunca debe aparecer en logs
        return "AdminProperties[email=" + email + "]";
    }
}
