package com.proyecto.auth.web;

import com.proyecto.auth.service.AuthService;
import com.proyecto.auth.service.AuthTokens;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.enums.ParameterIn;
import io.swagger.v3.oas.annotations.headers.Header;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirements;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
@Tag(name = "Autenticación")
@SecurityRequirements // ninguno de estos endpoints exige access token
public class AuthController {

    private static final String PROBLEM = "application/problem+json";
    private static final String SET_COOKIE_DOC = "Cookie `refresh_token` con el refresh token nuevo "
            + "(HttpOnly, SameSite=Strict, Path configurable, por defecto /api/auth; ADR-0008)";

    private final AuthService service;
    private final RefreshCookies cookies;

    public AuthController(AuthService service, RefreshCookies cookies) {
        this.service = service;
        this.cookies = cookies;
    }

    @PostMapping("/register")
    @Operation(summary = "Registrarme (US-AUTH-01)",
            description = "Crea una cuenta con rol USER y devuelve la sesión iniciada (RN-AUTH-01, 02, 03).")
    @ApiResponse(responseCode = "201", description = "Cuenta creada",
            headers = @Header(name = "Set-Cookie", description = SET_COOKIE_DOC, schema = @Schema(type = "string")))
    @ApiResponse(responseCode = "400", description = "Email o contraseña inválidos (detalle por campo en `errors`)",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "409", description = "Ya existe una cuenta con ese email",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    public ResponseEntity<AuthTokens> register(@Valid @RequestBody RegisterRequest request) {
        return withCookie(HttpStatus.CREATED, service.register(request.email(), request.password()));
    }

    @PostMapping("/login")
    @Operation(summary = "Iniciar sesión (US-AUTH-02)",
            description = "Devuelve access token RS256 (15 min) y refresh token (7 días), este último también en la "
                    + "cookie `refresh_token`. Cinco fallos seguidos bloquean la cuenta 15 minutos "
                    + "(RN-AUTH-04, 05, 06, 09).")
    @ApiResponse(responseCode = "200", description = "Sesión iniciada",
            headers = @Header(name = "Set-Cookie", description = SET_COOKIE_DOC, schema = @Schema(type = "string")))
    @ApiResponse(responseCode = "400", description = "Faltan campos o son inválidos",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "401", description = "Email o contraseña incorrectos (mismo mensaje en ambos casos)",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "423", description = "Cuenta bloqueada; la cabecera Retry-After indica los segundos de espera",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    public ResponseEntity<AuthTokens> login(@Valid @RequestBody LoginRequest request) {
        return withCookie(HttpStatus.OK, service.login(request.email(), request.password()));
    }

    @PostMapping(path = "/refresh", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Renovar sesión (US-AUTH-03)",
            description = "Cambia un refresh token vigente por un access token nuevo y un refresh token nuevo de la "
                    + "misma familia (rotación, RN-AUTH-07), también en la cookie `refresh_token`. El token se lee de la "
                    + "cookie o, si no hay cookie, del cuerpo; si llegan ambos manda la cookie. Un token ya usado o "
                    + "revocado revoca toda su familia (RN-AUTH-08). Todos los rechazos responden igual para no "
                    + "revelar el motivo.")
    @io.swagger.v3.oas.annotations.parameters.RequestBody(required = false,
            description = "Alternativa a la cookie para clientes que no son navegador: `{\"refreshToken\": \"…\"}`")
    @ApiResponse(responseCode = "200", description = "Sesión renovada; el refresh token anterior queda inválido",
            headers = @Header(name = "Set-Cookie", description = SET_COOKIE_DOC, schema = @Schema(type = "string")))
    @ApiResponse(responseCode = "400", description = "Cuerpo JSON malformado",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    @ApiResponse(responseCode = "401",
            description = "Refresh token ausente, inexistente, vencido, usado o revocado (mismo mensaje en todos los casos)",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    public ResponseEntity<AuthTokens> refresh(
            @Parameter(in = ParameterIn.COOKIE, name = RefreshCookies.NAME, required = false,
                    description = "Refresh token; es lo que envía el navegador (cookie HttpOnly)")
            @CookieValue(name = RefreshCookies.NAME, required = false) String cookie,
            @RequestBody(required = false) RefreshRequest body) {
        return withCookie(HttpStatus.OK, service.refresh(RefreshCookies.tokenFrom(cookie, body)));
    }

    @PostMapping(path = "/logout", consumes = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Cerrar sesión (US-AUTH-04)",
            description = "Revoca el refresh token enviado (con su familia: es la misma sesión) y borra la cookie "
                    + "`refresh_token`. No exige access token: el refresh token es la credencial. Es idempotente: "
                    + "responde 204 también si el token no se envía, no existe, venció o ya estaba revocado (RN-AUTH-08).")
    @io.swagger.v3.oas.annotations.parameters.RequestBody(required = false,
            description = "Alternativa a la cookie para clientes que no son navegador: `{\"refreshToken\": \"…\"}`")
    @ApiResponse(responseCode = "204", description = "Sesión cerrada, siempre; la cookie se borra con Max-Age=0",
            headers = @Header(name = "Set-Cookie", description = "Cookie `refresh_token` vacía y vencida, con los "
                    + "mismos Path y atributos con los que se emitió", schema = @Schema(type = "string")))
    @ApiResponse(responseCode = "400", description = "Cuerpo JSON malformado",
            content = @Content(mediaType = PROBLEM, schema = @Schema(implementation = ProblemDetail.class)))
    public ResponseEntity<Void> logout(
            @Parameter(in = ParameterIn.COOKIE, name = RefreshCookies.NAME, required = false,
                    description = "Refresh token; es lo que envía el navegador (cookie HttpOnly)")
            @CookieValue(name = RefreshCookies.NAME, required = false) String cookie,
            @RequestBody(required = false) RefreshRequest body) {
        service.logout(RefreshCookies.tokenFrom(cookie, body));
        return ResponseEntity.noContent().header(HttpHeaders.SET_COOKIE, cookies.clear()).build();
    }

    private ResponseEntity<AuthTokens> withCookie(HttpStatus status, AuthTokens tokens) {
        return ResponseEntity.status(status)
                .header(HttpHeaders.SET_COOKIE, cookies.issue(tokens.refreshToken()))
                .body(tokens);
    }
}
