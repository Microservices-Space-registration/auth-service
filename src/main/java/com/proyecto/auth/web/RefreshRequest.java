package com.proyecto.auth.web;

import io.swagger.v3.oas.annotations.media.Schema;

/** Cuerpo para los clientes que no son navegador. No se valida: un token vacío o ausente es simplemente un 401. */
public record RefreshRequest(
        @Schema(description = "Refresh token recibido en el registro, el login o la renovación anterior",
                accessMode = Schema.AccessMode.WRITE_ONLY) String refreshToken) {

    @Override
    public String toString() { // el token nunca debe aparecer en logs
        return "RefreshRequest[]";
    }
}
