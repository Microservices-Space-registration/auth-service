package com.proyecto.auth.config;

import java.nio.file.Path;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/** RN-AUTH-06: access 15 min, refresh 7 días. */
@ConfigurationProperties("jwt")
public record JwtProperties(Path privateKeyFile, Duration accessTtl, Duration refreshTtl) {
}
