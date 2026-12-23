package com.proyecto.auth.web;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;

/** El rol llega como texto para poder responder 400 con el detalle por campo (un enum fallaría antes, sin detalle). */
public record ChangeRoleRequest(
        @Schema(example = "ADMIN", allowableValues = {"USER", "ADMIN"})
        @NotNull(message = "es obligatorio") @Pattern(regexp = "USER|ADMIN", message = "debe ser USER o ADMIN") String role) {
}
