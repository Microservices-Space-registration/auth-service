package com.proyecto.auth.service;

import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "Par de tokens de una sesión")
public record AuthTokens(
        @Schema(description = "JWT RS256 de 15 minutos", example = "eyJhbGciOiJSUzI1NiJ9...") String accessToken,
        @Schema(description = "Token opaco de un solo uso, válido 7 días") String refreshToken,
        @Schema(example = "Bearer") String tokenType,
        @Schema(description = "Segundos de vida del access token", example = "900") long expiresIn) {
}
