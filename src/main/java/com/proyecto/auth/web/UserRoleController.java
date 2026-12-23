package com.proyecto.auth.web;

import com.proyecto.auth.domain.Role;
import com.proyecto.auth.service.CallerIdentity;
import com.proyecto.auth.service.UserRoleService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.UUID;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth/users")
@Tag(name = "Roles")
public class UserRoleController {

    private static final String PROBLEM = "application/problem+json";

    private final UserRoleService service;

    public UserRoleController(UserRoleService service) {
        this.service = service;
    }

    @PutMapping("/{id}/role")
    @Operation(summary = "Cambiar el rol de un usuario (US-AUTH-05)",
            description = "Solo un ADMIN puede (RN-AUTH-03). El gateway valida el JWT y pone `X-User-Id` y `X-User-Role`, "
                    + "que el servicio lee y comprueba (RN-AUTH-10). El usuario tiene el rol nuevo en los tokens que se "
                    + "emitan desde ahora (login y renovación); el access token que ya tuviera lo conserva hasta que "
                    + "venza (15 min). Poner el rol que ya tenía no es un error.")
    @ApiResponse(responseCode = "200", description = "Rol cambiado (o ya era ese)")
    @ApiResponse(responseCode = "400", description = "`id` que no es un UUID o `role` distinto de USER y ADMIN (detalle en `errors`)",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "401", description = "Faltan `X-User-Id` o `X-User-Role`, o no son válidas",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "403", description = "Quien llama no es ADMIN",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "404", description = "No existe un usuario con ese id",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    public UserRoleResponse changeRole(@Parameter(hidden = true) CallerIdentity caller,
                                       @PathVariable UUID id, @Valid @RequestBody ChangeRoleRequest request) {
        return UserRoleResponse.from(service.changeRole(caller, id, Role.valueOf(request.role())));
    }
}
