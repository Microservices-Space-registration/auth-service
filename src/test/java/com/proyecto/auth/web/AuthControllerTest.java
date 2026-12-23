package com.proyecto.auth.web;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.proyecto.auth.service.AuthService;
import com.proyecto.auth.service.AuthTokens;
import com.proyecto.auth.service.EmailAlreadyExistsException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

@WebMvcTest(AuthController.class)
@Import(ApiExceptionHandler.class)
class AuthControllerTest {

    private static final String PROBLEM = "application/problem+json";

    @Autowired MockMvc mvc;
    @MockBean AuthService service;

    private ResultActions register(String json) throws Exception {
        return mvc.perform(post("/auth/register").contentType(MediaType.APPLICATION_JSON).content(json));
    }

    @Test
    void US_AUTH_01_CA1_201ConAmbosTokensYSinLaContrasena() throws Exception {
        when(service.register("ana@mail.com", "Segura123"))
                .thenReturn(new AuthTokens("acc", "ref", "Bearer", 900));

        register("{\"email\":\"ana@mail.com\",\"password\":\"Segura123\"}")
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.accessToken").value("acc"))
                .andExpect(jsonPath("$.refreshToken").value("ref"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900))
                .andExpect(content().string(not(containsString("Segura123"))));
    }

    @Test
    void elControladorEntregaElEmailNormalizadoAlServicio() throws Exception {
        when(service.register("ana@mail.com", "Segura123")).thenReturn(new AuthTokens("a", "r", "Bearer", 900));

        register("{\"email\":\" ANA@Mail.com \",\"password\":\"Segura123\"}").andExpect(status().isCreated());
        verify(service).register(eq("ana@mail.com"), eq("Segura123"));
    }

    @Test
    void US_AUTH_01_CA2_409CuandoElEmailYaExiste() throws Exception {
        when(service.register(any(), any())).thenThrow(new EmailAlreadyExistsException());

        register("{\"email\":\"ana@mail.com\",\"password\":\"Segura123\"}")
                .andExpect(status().isConflict())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM))
                .andExpect(jsonPath("$.status").value(409));
    }

    @Test
    void US_AUTH_01_CA3_400ConElDetalleDelCampoYSinEcoDeLaContrasena() throws Exception {
        register("{\"email\":\"ana@mail.com\",\"password\":\"corta\"}")
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM))
                .andExpect(jsonPath("$.errors.password").exists())
                .andExpect(jsonPath("$.errors.email").doesNotExist())
                .andExpect(content().string(not(containsString("corta"))));
        verifyNoInteractions(service);
    }

    @Test
    void US_AUTH_01_CA3_contrasenaDe73CaracteresEs400() throws Exception {
        register("{\"email\":\"ana@mail.com\",\"password\":\"" + "a".repeat(73) + "\"}")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.password").exists());
    }

    @Test
    void contrasenaDe72CaracteresSeAcepta() throws Exception {
        when(service.register(any(), any())).thenReturn(new AuthTokens("a", "r", "Bearer", 900));
        register("{\"email\":\"ana@mail.com\",\"password\":\"" + "a".repeat(72) + "\"}")
                .andExpect(status().isCreated());
    }

    @Test
    void reportaTodosLosCamposInvalidosAlaVez() throws Exception {
        register("{\"email\":\"no-es-email\",\"password\":\"x\"}")
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.email").exists())
                .andExpect(jsonPath("$.errors.password").exists());
    }

    @Test
    void camposAusentesSon400() throws Exception {
        register("{}").andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.email").exists())
                .andExpect(jsonPath("$.errors.password").exists());
    }

    @Test
    void jsonMalformadoEs400ProblemJson() throws Exception {
        register("{\"email\":").andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM));
        verify(service, never()).register(any(), any());
    }

    @Test
    void sinCuerpoEs400() throws Exception {
        mvc.perform(post("/auth/register").contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isBadRequest());
    }

    @Test
    void contentTypeNoJsonEs415() throws Exception {
        mvc.perform(post("/auth/register").contentType(MediaType.TEXT_PLAIN).content("x"))
                .andExpect(status().isUnsupportedMediaType());
    }

    @Test
    void metodoNoPermitidoEs405() throws Exception {
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/auth/register"))
                .andExpect(status().isMethodNotAllowed());
    }
}
