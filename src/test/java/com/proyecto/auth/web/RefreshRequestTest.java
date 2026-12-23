package com.proyecto.auth.web;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class RefreshRequestTest {

    @Test
    void elTokenNuncaApareceAlImprimirLaPeticion() {
        assertThat(new RefreshRequest("super-secreto-123").toString()).doesNotContain("super-secreto-123");
        assertThat(new RefreshRequest(null).toString()).isNotBlank();
    }
}
