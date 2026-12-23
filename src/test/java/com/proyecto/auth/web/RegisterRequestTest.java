package com.proyecto.auth.web;

import static org.assertj.core.api.Assertions.assertThat;

import jakarta.validation.Validation;
import jakarta.validation.Validator;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RegisterRequestTest {

    private static final Validator VALIDATOR = Validation.buildDefaultValidatorFactory().getValidator();

    private static Set<String> invalidFields(String email, String password) {
        return VALIDATOR.validate(new RegisterRequest(email, password)).stream()
                .map(v -> v.getPropertyPath().toString()).collect(Collectors.toSet());
    }

    @Test
    void datosValidosNoTienenErrores() {
        assertThat(invalidFields("ana@mail.com", "Segura123")).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(ints = {8, 72})
    void US_AUTH_01_CA3_longitudesLimiteDeLaContrasenaSonValidas(int length) {
        assertThat(invalidFields("ana@mail.com", "a".repeat(length))).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 7, 73, 200})
    void US_AUTH_01_CA3_contrasenaFueraDeRangoEsInvalida(int length) {
        assertThat(invalidFields("ana@mail.com", "a".repeat(length))).containsExactly("password");
    }

    @Test
    void contrasenaNulaOEnBlancoEsInvalida() {
        assertThat(invalidFields("ana@mail.com", null)).containsExactly("password");
        assertThat(invalidFields("ana@mail.com", "        ")).containsExactly("password");
    }

    @Test
    void borde_72caracteresQuePesanMasDe72BytesSeRechazan() {
        assertThat(invalidFields("ana@mail.com", "ñ".repeat(36))).isEmpty();  // 72 bytes
        assertThat(invalidFields("ana@mail.com", "ñ".repeat(37))).containsExactly("password"); // 74 bytes
    }

    @ParameterizedTest
    @ValueSource(strings = {"sin-arroba", "@mail.com", "ana@", "ana @mail.com", ""})
    void emailMalFormadoOVacioEsInvalido(String email) {
        assertThat(invalidFields(email, "Segura123")).containsExactly("email");
    }

    @Test
    void emailNuloEsInvalido() {
        assertThat(invalidFields(null, "Segura123")).containsExactly("email");
    }

    @Test
    void borde_emailDe254CaracteresEsValidoYDe255No() {
        String local = "a".repeat(64);
        String domain = "b".repeat(63) + "." + "b".repeat(63) + "." + "b".repeat(61); // 189 caracteres
        String email254 = local + "@" + domain;
        assertThat(email254).hasSize(254);
        assertThat(invalidFields(email254, "Segura123")).isEmpty();
        assertThat(invalidFields(email254 + "b", "Segura123")).containsExactly("email");
    }

    @Test
    void elConstructorNormalizaElEmailYEspaciosAlrededorSonValidos() {
        RegisterRequest request = new RegisterRequest("  ANA@Mail.com ", "Segura123");
        assertThat(request.email()).isEqualTo("ana@mail.com");
        assertThat(VALIDATOR.validate(request)).isEmpty();
    }

    @Test
    void CA4_toStringNoExponeLaContrasena() {
        assertThat(new RegisterRequest("ana@mail.com", "Segura123").toString())
                .doesNotContain("Segura123").contains("ana@mail.com");
    }
}
