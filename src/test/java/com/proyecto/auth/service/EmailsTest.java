package com.proyecto.auth.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Locale;
import org.junit.jupiter.api.Test;

class EmailsTest {

    @Test
    void US_AUTH_01_pasaAMinusculasYQuitaEspacios() {
        assertThat(Emails.normalize("  ANA@Mail.COM \t")).isEqualTo("ana@mail.com");
    }

    @Test
    void nuloSeQuedaNulo() {
        assertThat(Emails.normalize(null)).isNull();
    }

    @Test
    void cadenaVaciaOSoloEspaciosQuedaVacia() {
        assertThat(Emails.normalize("   ")).isEmpty();
    }

    @Test
    void noDependeDelIdiomaDelSistema() { // en turco "I".toLowerCase() daría "ı" (sin punto)
        Locale anterior = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));
            assertThat(Emails.normalize("INFO@MAIL.COM")).isEqualTo("info@mail.com");
        } finally {
            Locale.setDefault(anterior);
        }
    }
}
