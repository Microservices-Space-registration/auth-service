package com.proyecto.auth.web;

import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.proyecto.auth.config.CookieProperties;
import com.proyecto.auth.config.JwtProperties;
import com.proyecto.auth.service.AccountLockedException;
import com.proyecto.auth.service.AuthService;
import com.proyecto.auth.service.AuthTokens;
import com.proyecto.auth.service.EmailAlreadyExistsException;
import com.proyecto.auth.service.InvalidCredentialsException;
import com.proyecto.auth.service.InvalidRefreshTokenException;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

@WebMvcTest(AuthController.class)
@Import({ApiExceptionHandler.class, RefreshCookies.class})
@EnableConfigurationProperties({CookieProperties.class, JwtProperties.class}) // el slice web no escanea las @ConfigurationProperties
class AuthControllerTest {

    private static final String PROBLEM = "application/problem+json";
    private static final String SET_COOKIE = "Set-Cookie";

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

    private ResultActions login(String json) throws Exception {
        return mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON).content(json));
    }

    @Test
    void US_AUTH_02_CA1_200ConAmbosTokens() throws Exception {
        when(service.login("ana@mail.com", "Segura123")).thenReturn(new AuthTokens("acc", "ref", "Bearer", 900));

        login("{\"email\":\"Ana@Mail.com\",\"password\":\"Segura123\"}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("acc"))
                .andExpect(jsonPath("$.refreshToken").value("ref"))
                .andExpect(jsonPath("$.expiresIn").value(900))
                .andExpect(content().string(not(containsString("Segura123"))));
    }

    @Test
    void US_AUTH_02_CA2_401ProblemJsonSinPistasDeQueCampoFallo() throws Exception {
        when(service.login(any(), any())).thenThrow(new InvalidCredentialsException());

        login("{\"email\":\"ana@mail.com\",\"password\":\"Equivocada1\"}")
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM))
                .andExpect(jsonPath("$.detail").value("Email o contraseña incorrectos"))
                .andExpect(content().string(not(containsString("Equivocada1"))));
    }

    @Test
    void US_AUTH_02_CA3_423ConRetryAfterEnSegundos() throws Exception {
        when(service.login(any(), any())).thenThrow(new AccountLockedException(840));

        login("{\"email\":\"ana@mail.com\",\"password\":\"Segura123\"}")
                .andExpect(status().isLocked())
                .andExpect(org.springframework.test.web.servlet.result.MockMvcResultMatchers.header().string("Retry-After", "840"))
                .andExpect(content().contentTypeCompatibleWith(PROBLEM))
                .andExpect(jsonPath("$.status").value(423));
    }

    @Test
    void loginSinCamposEs400() throws Exception {
        login("{}").andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.email").exists())
                .andExpect(jsonPath("$.errors.password").exists());
        verifyNoInteractions(service);
    }

    @Test
    void loginNoRevelaLasReglasDelRegistro_unaContrasenaCortaLlegaAlServicio() throws Exception {
        when(service.login(any(), any())).thenThrow(new InvalidCredentialsException());
        login("{\"email\":\"no-es-un-email\",\"password\":\"x\"}").andExpect(status().isUnauthorized());
    }

    @Test
    void loginConContrasenaDeMasDe72CaracteresEs400() throws Exception {
        login("{\"email\":\"ana@mail.com\",\"password\":\"" + "a".repeat(73) + "\"}")
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.errors.password").exists());
    }

    @Test
    void loginConJsonMalformadoEs400() throws Exception {
        login("{\"email\"").andExpect(status().isBadRequest());
    }

    private ResultActions refresh(String json) throws Exception {
        return mvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON).content(json));
    }

    @Test
    void US_AUTH_03_CA1_200ConAmbosTokensNuevos() throws Exception {
        when(service.refresh("viejo")).thenReturn(new AuthTokens("acc2", "ref2", "Bearer", 900));

        refresh("{\"refreshToken\":\"viejo\"}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("acc2"))
                .andExpect(jsonPath("$.refreshToken").value("ref2"))
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900));
    }

    @Test
    void US_AUTH_03_CA2_CA3_401ProblemJsonConUnMensajeQueNoRevelaElMotivo() throws Exception {
        when(service.refresh(any())).thenThrow(new InvalidRefreshTokenException());

        refresh("{\"refreshToken\":\"usado\"}")
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM))
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.detail").value("Refresh token inválido, vencido o revocado"))
                .andExpect(content().string(not(containsString("usado"))));
    }

    @Test
    void borde_sinCuerpoElServicioRecibeNullYDecideElRechazo() throws Exception {
        when(service.refresh(null)).thenThrow(new InvalidRefreshTokenException());

        mvc.perform(post("/auth/refresh")).andExpect(status().isUnauthorized());
    }

    @Test
    void borde_objetoJsonVacioOTokenNuloLlegaComoNull() throws Exception {
        when(service.refresh(null)).thenThrow(new InvalidRefreshTokenException());

        refresh("{}").andExpect(status().isUnauthorized());
        refresh("{\"refreshToken\":null}").andExpect(status().isUnauthorized());
        verify(service, org.mockito.Mockito.times(2)).refresh(null);
    }

    @Test
    void borde_tokenEnBlancoSePasaTalCualAlServicio() throws Exception {
        when(service.refresh("   ")).thenThrow(new InvalidRefreshTokenException());

        refresh("{\"refreshToken\":\"   \"}").andExpect(status().isUnauthorized());
    }

    @Test
    void borde_jsonMalformadoEs400ProblemJsonYNoLlegaAlServicio() throws Exception {
        refresh("{\"refreshToken\":").andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM));
        verify(service, never()).refresh(any());
    }

    @Test
    void borde_unCuerpoQueNoEsJsonEs415YNoLlegaAlServicio() throws Exception {
        mvc.perform(post("/auth/refresh").contentType(MediaType.TEXT_PLAIN).content("viejo"))
                .andExpect(status().isUnsupportedMediaType());
        mvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_FORM_URLENCODED).content("refreshToken=viejo"))
                .andExpect(status().isUnsupportedMediaType());
        verify(service, never()).refresh(any());
    }

    @Test
    void refreshSoloAceptaPost() throws Exception {
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/auth/refresh"))
                .andExpect(status().isMethodNotAllowed());
    }

    // --- cookie refresh_token (ADR-0008) ---

    private static final org.hamcrest.Matcher<String> REFRESH_COOKIE = allOf(
            containsString("HttpOnly"), containsString("SameSite=Strict"), containsString("Path=/api/auth"),
            containsString("Max-Age=604800"), containsString("Secure"));

    private ResultActions refreshWithCookie(String cookieValue) throws Exception {
        return mvc.perform(post("/auth/refresh").cookie(new Cookie("refresh_token", cookieValue)));
    }

    @Test
    void registerPoneLaCookieDeSesionYElCuerpoNoCambia() throws Exception {
        when(service.register(any(), any())).thenReturn(new AuthTokens("acc", "ref-registro", "Bearer", 900));

        register("{\"email\":\"ana@mail.com\",\"password\":\"Segura123\"}")
                .andExpect(status().isCreated())
                .andExpect(header().string(SET_COOKIE, allOf(startsWith("refresh_token=ref-registro;"), REFRESH_COOKIE)))
                .andExpect(jsonPath("$.refreshToken").value("ref-registro"));
    }

    @Test
    void loginPoneLaCookieDeSesionYElCuerpoNoCambia() throws Exception {
        when(service.login(any(), any())).thenReturn(new AuthTokens("acc", "ref-login", "Bearer", 900));

        login("{\"email\":\"ana@mail.com\",\"password\":\"Segura123\"}")
                .andExpect(status().isOk())
                .andExpect(header().string(SET_COOKIE, allOf(startsWith("refresh_token=ref-login;"), REFRESH_COOKIE)))
                .andExpect(jsonPath("$.refreshToken").value("ref-login"));
    }

    @Test
    void US_AUTH_03_CA1_refreshPoneLaCookieNuevaYElCuerpoNoCambia() throws Exception {
        when(service.refresh("viejo")).thenReturn(new AuthTokens("acc2", "ref-nuevo", "Bearer", 900));

        refresh("{\"refreshToken\":\"viejo\"}")
                .andExpect(status().isOk())
                .andExpect(header().string(SET_COOKIE, allOf(startsWith("refresh_token=ref-nuevo;"), REFRESH_COOKIE)))
                .andExpect(jsonPath("$.refreshToken").value("ref-nuevo"));
    }

    @Test
    void errores_ningunaRespuestaDeErrorPoneLaCookie() throws Exception {
        when(service.login(any(), any())).thenThrow(new InvalidCredentialsException());
        when(service.refresh(any())).thenThrow(new InvalidRefreshTokenException());

        login("{\"email\":\"ana@mail.com\",\"password\":\"Equivocada1\"}").andExpect(header().doesNotExist(SET_COOKIE));
        refresh("{\"refreshToken\":\"x\"}").andExpect(status().isUnauthorized()).andExpect(header().doesNotExist(SET_COOKIE));
        register("{\"email\":\"mala\"}").andExpect(status().isBadRequest()).andExpect(header().doesNotExist(SET_COOKIE));
    }

    @Test
    void US_AUTH_03_elNavegadorRenuevaSoloConLaCookieYSinCuerpo() throws Exception {
        when(service.refresh("de-la-cookie")).thenReturn(new AuthTokens("acc", "ref-nuevo", "Bearer", 900));

        refreshWithCookie("de-la-cookie").andExpect(status().isOk()).andExpect(jsonPath("$.refreshToken").value("ref-nuevo"));
    }

    @Test
    void borde_siLlegaCookieYCuerpoManadaLaCookie() throws Exception {
        when(service.refresh("de-la-cookie")).thenReturn(new AuthTokens("acc", "ref-nuevo", "Bearer", 900));

        mvc.perform(post("/auth/refresh").cookie(new Cookie("refresh_token", "de-la-cookie"))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":\"del-cuerpo\"}"))
                .andExpect(status().isOk());

        verify(service).refresh("de-la-cookie");
        verify(service, never()).refresh("del-cuerpo");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "   "})
    void borde_unaCookieEnBlancoSeIgnoraYSeUsaElCuerpo(String blank) throws Exception {
        when(service.refresh("del-cuerpo")).thenReturn(new AuthTokens("acc", "ref-nuevo", "Bearer", 900));

        mvc.perform(post("/auth/refresh").cookie(new Cookie("refresh_token", blank))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":\"del-cuerpo\"}"))
                .andExpect(status().isOk());
    }

    // --- logout (US-AUTH-04) ---

    // MockMvc reescribe la fecha ("Thu, 1 Jan 1970"), el servidor real la deja con día de dos cifras: se acepta ambas.
    private static final org.hamcrest.Matcher<String> CLEARED_COOKIE = allOf(
            startsWith("refresh_token=;"), containsString("Max-Age=0"), containsString("Expires=Thu, "),
            containsString("Jan 1970 00:00:00 GMT"), containsString("Path=/api/auth"), containsString("HttpOnly"),
            containsString("SameSite=Strict"), containsString("Secure"));

    @Test
    void US_AUTH_04_CA1_logoutConCookieEs204SinCuerpoYBorraLaCookie() throws Exception {
        mvc.perform(post("/auth/logout").cookie(new Cookie("refresh_token", "mi-token")))
                .andExpect(status().isNoContent())
                .andExpect(header().string(SET_COOKIE, CLEARED_COOKIE))
                .andExpect(content().string(""));

        verify(service).logout("mi-token");
    }

    @Test
    void US_AUTH_04_CA1_logoutConCuerpoParaClientesQueNoSonNavegador() throws Exception {
        mvc.perform(post("/auth/logout").contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":\"del-cuerpo\"}"))
                .andExpect(status().isNoContent())
                .andExpect(header().string(SET_COOKIE, CLEARED_COOKIE));

        verify(service).logout("del-cuerpo");
    }

    @Test
    void US_AUTH_04_CA2_sinTokenSigueSiendo204YBorraLaCookie() throws Exception {
        mvc.perform(post("/auth/logout")).andExpect(status().isNoContent()).andExpect(header().string(SET_COOKIE, CLEARED_COOKIE));
        mvc.perform(post("/auth/logout").contentType(MediaType.APPLICATION_JSON).content("{}")).andExpect(status().isNoContent());

        verify(service, org.mockito.Mockito.times(2)).logout(null);
    }

    @Test
    void borde_logoutConCookieYCuerpoUsaLaCookie() throws Exception {
        mvc.perform(post("/auth/logout").cookie(new Cookie("refresh_token", "de-la-cookie"))
                        .contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":\"del-cuerpo\"}"))
                .andExpect(status().isNoContent());

        verify(service).logout("de-la-cookie");
        verify(service, never()).logout("del-cuerpo");
    }

    @Test
    void borde_logoutNoExigeAccessTokenNiCabecerasDeIdentidad() throws Exception {
        mvc.perform(post("/auth/logout")).andExpect(status().isNoContent()); // sin Authorization ni X-User-*
    }

    @Test
    void borde_logoutConJsonMalformadoEs400ProblemJsonYNoLlegaAlServicio() throws Exception {
        mvc.perform(post("/auth/logout").contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":"))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(PROBLEM));
        verify(service, never()).logout(any());
    }

    @Test
    void borde_logoutConCuerpoQueNoEsJsonEs415() throws Exception {
        mvc.perform(post("/auth/logout").contentType(MediaType.TEXT_PLAIN).content("algo"))
                .andExpect(status().isUnsupportedMediaType());
        verify(service, never()).logout(any());
    }

    @Test
    void logoutSoloAceptaPost() throws Exception {
        mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/auth/logout"))
                .andExpect(status().isMethodNotAllowed());
    }

    @Test
    void borde_otraCookieQueNoEsRefreshTokenNoCuenta() throws Exception {
        when(service.refresh(null)).thenThrow(new InvalidRefreshTokenException());

        mvc.perform(post("/auth/refresh").cookie(new Cookie("otra", "valor"))).andExpect(status().isUnauthorized());
    }
}
