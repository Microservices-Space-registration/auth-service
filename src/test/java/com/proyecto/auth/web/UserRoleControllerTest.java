package com.proyecto.auth.web;

import static org.hamcrest.Matchers.aMapWithSize;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.proyecto.auth.domain.Role;
import com.proyecto.auth.domain.User;
import com.proyecto.auth.service.CallerIdentity;
import com.proyecto.auth.service.ForbiddenException;
import com.proyecto.auth.service.UserNotFoundException;
import com.proyecto.auth.service.UserRoleService;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

@WebMvcTest(UserRoleController.class)
@Import(ApiExceptionHandler.class) // CallerIdentityResolver entra solo: el slice web incluye los HandlerMethodArgumentResolver
class UserRoleControllerTest {

    private static final String PROBLEM = "application/problem+json";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final UUID ADMIN_ID = UUID.randomUUID();
    private static final UUID TARGET = UUID.randomUUID();

    @Autowired MockMvc mvc;
    @MockBean UserRoleService service;

    private static User user(Role role) {
        return new User(TARGET, "ana@mail.com", "$2a$secreto", role, Instant.parse("2026-01-01T10:00:00Z"));
    }

    private ResultActions call(String id, String role, String path, String body) throws Exception {
        MockHttpServletRequestBuilder request = put("/auth/users/" + path + "/role").contentType(MediaType.APPLICATION_JSON).content(body);
        if (id != null) {
            request.header("X-User-Id", id);
        }
        if (role != null) {
            request.header("X-User-Role", role);
        }
        return mvc.perform(request);
    }

    private ResultActions asAdmin(String path, String body) throws Exception {
        return call(ADMIN_ID.toString(), "ADMIN", path, body);
    }

    @Test
    void US_AUTH_05_CA1_200ConElUsuarioYSuRolNuevo() throws Exception {
        when(service.changeRole(new CallerIdentity(ADMIN_ID, Role.ADMIN), TARGET, Role.ADMIN)).thenReturn(user(Role.ADMIN));

        asAdmin(TARGET.toString(), "{\"role\":\"ADMIN\"}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(TARGET.toString()))
                .andExpect(jsonPath("$.email").value("ana@mail.com"))
                .andExpect(jsonPath("$.role").value("ADMIN"))
                .andExpect(jsonPath("$", aMapWithSize(3)))
                .andExpect(content().string(not(containsString("secreto")))); // la entidad no sale por la API
    }

    @Test
    void US_AUTH_05_CA1_tambienSePuedeQuitarElRolAdmin() throws Exception {
        when(service.changeRole(new CallerIdentity(ADMIN_ID, Role.ADMIN), TARGET, Role.USER)).thenReturn(user(Role.USER));

        asAdmin(TARGET.toString(), "{\"role\":\"USER\"}").andExpect(status().isOk()).andExpect(jsonPath("$.role").value("USER"));
    }

    @Test
    void elServicioRecibeLaIdentidadDeLasCabecerasNoDelCuerpo() throws Exception {
        when(service.changeRole(any(), any(), any())).thenReturn(user(Role.ADMIN));
        UUID otherCaller = UUID.randomUUID();

        call(otherCaller.toString(), "ADMIN", TARGET.toString(), "{\"role\":\"ADMIN\",\"userId\":\"" + ADMIN_ID + "\"}")
                .andExpect(status().isOk());

        verify(service).changeRole(new CallerIdentity(otherCaller, Role.ADMIN), TARGET, Role.ADMIN);
    }

    @Test
    void US_AUTH_05_CA2_403ProblemJsonCuandoQuienLlamaNoEsAdmin() throws Exception {
        when(service.changeRole(new CallerIdentity(ADMIN_ID, Role.USER), TARGET, Role.ADMIN)).thenThrow(new ForbiddenException());

        call(ADMIN_ID.toString(), "USER", TARGET.toString(), "{\"role\":\"ADMIN\"}")
                .andExpect(status().isForbidden())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM))
                .andExpect(jsonPath("$.status").value(403))
                .andExpect(jsonPath("$.title").value("Acceso denegado"))
                .andExpect(jsonPath("$.detail").value("Solo un ADMIN puede hacer esto"));
    }

    @Test
    void US_AUTH_05_CA3_404ProblemJsonSiElUsuarioNoExiste() throws Exception {
        when(service.changeRole(any(), any(), any())).thenThrow(new UserNotFoundException());

        asAdmin(UUID.randomUUID().toString(), "{\"role\":\"ADMIN\"}")
                .andExpect(status().isNotFound())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM))
                .andExpect(jsonPath("$.status").value(404))
                .andExpect(jsonPath("$.title").value("Usuario no encontrado"));
    }

    // --- sin identidad: 401 ---

    @Test
    void sinCabecerasDeIdentidadEs401ProblemJson() throws Exception {
        call(null, null, TARGET.toString(), "{\"role\":\"ADMIN\"}")
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM))
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.title").value("No autenticado"));
        verifyNoInteractions(service);
    }

    @Test
    void conSoloUnaDeLasDosCabecerasEs401() throws Exception {
        call(ADMIN_ID.toString(), null, TARGET.toString(), "{\"role\":\"ADMIN\"}").andExpect(status().isUnauthorized());
        call(null, "ADMIN", TARGET.toString(), "{\"role\":\"ADMIN\"}").andExpect(status().isUnauthorized());
        verifyNoInteractions(service);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "no-es-un-uuid", "123", "'; DROP TABLE users;--", "00000000-0000-0000-0000-00000000000g"})
    void unXUserIdQueNoEsUuidEs401(String id) throws Exception {
        call(id, "ADMIN", TARGET.toString(), "{\"role\":\"ADMIN\"}").andExpect(status().isUnauthorized());
        verifyNoInteractions(service);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "admin", "Admin", "user", "SUPERADMIN", "ROOT", "ADMIN,USER", "null"})
    void unXUserRoleQueNoEsUserNiAdminEs401(String role) throws Exception {
        call(ADMIN_ID.toString(), role, TARGET.toString(), "{\"role\":\"ADMIN\"}").andExpect(status().isUnauthorized());
        verifyNoInteractions(service);
    }

    @Test
    void el401NoRepiteLoRecibido() throws Exception {
        call("id-secreto", "ROL-SECRETO", TARGET.toString(), "{\"role\":\"ADMIN\"}")
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(not(containsString("secreto"))))
                .andExpect(content().string(not(containsString("SECRETO"))));
    }

    // --- datos mal formados: 400 ---

    @ParameterizedTest
    @ValueSource(strings = {"no-es-uuid", "123", "00000000-0000-0000-0000-00000000000g"})
    void unIdQueNoEsUuidEs400ConElDetalleDelCampo(String id) throws Exception {
        asAdmin(id, "{\"role\":\"ADMIN\"}")
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM))
                .andExpect(jsonPath("$.title").value("Datos inválidos"))
                .andExpect(jsonPath("$.errors.id").value("tiene un formato inválido"));
        verifyNoInteractions(service);
    }

    @Test
    void elDetalleDelErrorDeUnIdMalFormadoNoRepiteLoRecibido() throws Exception {
        asAdmin("no-es-uuid-secreto", "{\"role\":\"ADMIN\"}")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.detail").value(not(containsString("secreto"))))
                .andExpect(jsonPath("$.errors.id").value(not(containsString("secreto")))); // `instance` es la ruta pedida, como siempre
    }

    @ParameterizedTest
    @ValueSource(strings = {"SUPERADMIN", "admin", "Admin", "user", "ROOT", "", " ", " ADMIN", "ADMIN ", "ADMIN\n", "USER|ADMIN", "5", "true"})
    void unRolQueNoEsUserNiAdminEs400ConElDetalleDelCampo(String role) throws Exception {
        asAdmin(TARGET.toString(), "{\"role\":" + JSON.writeValueAsString(role) + "}")
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM))
                .andExpect(jsonPath("$.errors.role").value("debe ser USER o ADMIN"));
        verifyNoInteractions(service);
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"role\":null}", "{\"rol\":\"ADMIN\"}"})
    void sinRolEs400ConElDetalleDelCampo(String body) throws Exception {
        asAdmin(TARGET.toString(), body)
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.role").value("es obligatorio"));
        verifyNoInteractions(service);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "null", "[]", "{\"role\":", "{\"role\":{\"x\":1}}", "{\"role\":[\"ADMIN\"]}", "no es json"})
    void unCuerpoQueNoEsElEsperadoEs400SinLlegarAlServicio(String body) throws Exception {
        asAdmin(TARGET.toString(), body)
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM));
        verifyNoInteractions(service);
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"role\":5}", "{\"role\":true}"})
    void borde_unRolQueNoEsTextoTambienEs400ConElDetalleDelCampo(String body) throws Exception {
        asAdmin(TARGET.toString(), body).andExpect(status().isBadRequest()).andExpect(jsonPath("$.errors.role").exists());
        verifyNoInteractions(service);
    }

    @Test
    void unCuerpoQueNoEsJsonEs415() throws Exception {
        mvc.perform(put("/auth/users/" + TARGET + "/role").contentType(MediaType.TEXT_PLAIN).content("ADMIN")
                        .header("X-User-Id", ADMIN_ID.toString()).header("X-User-Role", "ADMIN"))
                .andExpect(status().isUnsupportedMediaType());
        verifyNoInteractions(service);
    }

    @Test
    void borde_unCampoDeMasEnElCuerpoSeIgnora() throws Exception {
        when(service.changeRole(any(), any(), any())).thenReturn(user(Role.ADMIN));

        asAdmin(TARGET.toString(), "{\"role\":\"ADMIN\",\"extra\":\"se ignora\"}").andExpect(status().isOk());
    }

    // --- orden de las comprobaciones ---

    @Test
    void sinIdentidadGanaElErrorDeIdentidadSobreLosDemas() throws Exception {
        call(null, null, "no-es-uuid", "{\"role\":\"SUPERADMIN\"}").andExpect(status().isUnauthorized());
        call("no-es-uuid", "ADMIN", "no-es-uuid", "esto no es json").andExpect(status().isUnauthorized());
        verifyNoInteractions(service);
    }

    @Test
    void laFormaSeValidaAntesDelRolDeQuienLlama() throws Exception {
        call(ADMIN_ID.toString(), "USER", TARGET.toString(), "{\"role\":\"SUPERADMIN\"}")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.role").exists());
        verifyNoInteractions(service);
    }

    @Test
    void laRutaSoloAceptaPut() throws Exception {
        mvc.perform(get("/auth/users/" + TARGET + "/role").header("X-User-Id", ADMIN_ID.toString()).header("X-User-Role", "ADMIN"))
                .andExpect(status().isMethodNotAllowed());
    }
}
