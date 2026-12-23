package com.proyecto.auth.web;

import com.proyecto.auth.service.Emails;
import com.proyecto.auth.validation.MaxBytes;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** No se exige formato de email ni largo mínimo: no se revelan las reglas del registro. */
public record LoginRequest(
        @Schema(example = "ana@mail.com") @NotBlank(message = "es obligatorio")
        @Size(max = 254, message = "no puede superar 254 caracteres") String email,
        @Schema(example = "Segura123", accessMode = Schema.AccessMode.WRITE_ONLY)
        @NotBlank(message = "es obligatoria") @Size(max = 72, message = "no puede superar 72 caracteres")
        @MaxBytes(72) String password) {

    public LoginRequest {
        email = Emails.normalize(email);
    }

    @Override
    public String toString() {
        return "LoginRequest[email=" + email + "]";
    }
}
