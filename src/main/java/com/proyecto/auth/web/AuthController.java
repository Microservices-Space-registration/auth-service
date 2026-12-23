package com.proyecto.auth.web;

import com.proyecto.auth.service.AuthService;
import com.proyecto.auth.service.AuthTokens;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
@Tag(name = "Autenticación")
public class AuthController {

    private static final String PROBLEM = "application/problem+json";

    private final AuthService service;

    public AuthController(AuthService service) {
        this.service = service;
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    @Operation(summary = "Registrarme (US-AUTH-01)",
            description = "Crea una cuenta con rol USER y devuelve la sesión iniciada (RN-AUTH-01, 02, 03).")
    @ApiResponse(responseCode = "201", description = "Cuenta creada")
    @ApiResponse(responseCode = "400", description = "Email o contraseña inválidos (detalle por campo en `errors`)",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "409", description = "Ya existe una cuenta con ese email",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    public AuthTokens register(@Valid @RequestBody RegisterRequest request) {
        return service.register(request.email(), request.password());
    }

    @PostMapping("/login")
    @Operation(summary = "Iniciar sesión (US-AUTH-02)",
            description = "Devuelve access token RS256 (15 min) y refresh token (7 días). "
                    + "Cinco fallos seguidos bloquean la cuenta 15 minutos (RN-AUTH-04, 05, 06, 09).")
    @ApiResponse(responseCode = "200", description = "Sesión iniciada")
    @ApiResponse(responseCode = "400", description = "Faltan campos o son inválidos",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "401", description = "Email o contraseña incorrectos (mismo mensaje en ambos casos)",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "423", description = "Cuenta bloqueada; la cabecera Retry-After indica los segundos de espera",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    public AuthTokens login(@Valid @RequestBody LoginRequest request) {
        return service.login(request.email(), request.password());
    }

    @PostMapping(path = "/refresh", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Renovar sesión (US-AUTH-03)",
            description = "Cambia un refresh token vigente por un access token nuevo y un refresh token nuevo de la "
                    + "misma familia (rotación, RN-AUTH-07). Un token ya usado o revocado revoca toda su familia "
                    + "(RN-AUTH-08). Todos los rechazos responden igual para no revelar el motivo.")
    @ApiResponse(responseCode = "200", description = "Sesión renovada; el refresh token anterior queda inválido")
    @ApiResponse(responseCode = "400", description = "Cuerpo JSON malformado",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "401",
            description = "Refresh token ausente, inexistente, vencido, usado o revocado (mismo mensaje en todos los casos)",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    public AuthTokens refresh(@RequestBody(required = false) RefreshRequest request) {
        return service.refresh(request == null ? null : request.refreshToken());
    }
}
