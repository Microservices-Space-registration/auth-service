package com.proyecto.auth.web;

import com.proyecto.auth.domain.Role;
import com.proyecto.auth.domain.User;
import io.swagger.v3.oas.annotations.media.Schema;
import java.util.UUID;

@Schema(description = "El usuario con su rol vigente")
public record UserRoleResponse(UUID id, @Schema(example = "ana@mail.com") String email, @Schema(example = "ADMIN") Role role) {

    static UserRoleResponse from(User user) {
        return new UserRoleResponse(user.getId(), user.getEmail(), user.getRole());
    }
}
