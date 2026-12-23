package com.proyecto.auth.web;

import com.proyecto.auth.service.Emails;
import com.proyecto.auth.validation.MaxBytes;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record RegisterRequest(
        @Schema(example = "ana@mail.com", description = "Se normaliza a minúsculas y sin espacios")
        @NotBlank(message = "es obligatorio") @Email(message = "no es un email válido")
        @Size(max = 254, message = "no puede superar 254 caracteres") String email,
        @Schema(example = "Segura123", description = "8 a 72 caracteres", accessMode = Schema.AccessMode.WRITE_ONLY)
        @NotBlank(message = "es obligatoria") @Size(min = 8, max = 72, message = "debe tener entre 8 y 72 caracteres")
        @MaxBytes(72) String password) {

    public RegisterRequest {
        email = Emails.normalize(email); // se valida el formato ya normalizado
    }

    @Override
    public String toString() { // la contraseña nunca debe aparecer en logs (CA-4)
        return "RegisterRequest[email=" + email + "]";
    }
}
