package com.proyecto.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

/**
 * CA-4 «el servicio no arranca»: arranca la aplicación entera (sin servidor web) contra el mismo PostgreSQL de las demás
 * pruebas y comprueba que el arranque falla con un mensaje claro que no repite la contraseña.
 */
class AdminSeedStartupTest {

    /** Los valores van como argumentos de línea de comandos: ganan al application.yml (las propiedades por defecto del builder no). */
    private static ConfigurableApplicationContext start(String... admin) {
        List<String> args = new ArrayList<>(List.of(
                "--spring.datasource.url=" + IntegrationTestBase.POSTGRES.getJdbcUrl(),
                "--spring.datasource.username=" + IntegrationTestBase.POSTGRES.getUsername(),
                "--spring.datasource.password=" + IntegrationTestBase.POSTGRES.getPassword(),
                "--jwt.private-key-file=" + TestKeys.writePrivateKey(TestKeys.VALID),
                "--spring.main.banner-mode=off"));
        for (String property : admin) {
            args.add("--" + property);
        }
        return new SpringApplicationBuilder(AuthApplication.class)
                .web(WebApplicationType.NONE)
                .run(args.toArray(String[]::new));
    }

    /** Según la versión de Spring Boot el fallo de un runner llega envuelto o tal cual: se mira siempre la causa original. */
    private static Throwable startupFailure(String... admin) {
        Throwable failure = catchThrowable(() -> start(admin).close());
        assertThat(failure).as("el servicio debía fallar al arrancar").isNotNull();
        while (failure.getCause() != null) {
            failure = failure.getCause();
        }
        return failure;
    }

    @Test
    void US_AUTH_05_CA4_conSoloElEmailElServicioNoArranca() {
        assertThat(startupFailure("auth.admin.email=solo-email@seed.test"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("falta ADMIN_PASSWORD");
    }

    @Test
    void US_AUTH_05_CA4_conSoloLaContrasenaElServicioNoArranca() {
        assertThat(startupFailure("auth.admin.password=ClaveSecreta123"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("falta ADMIN_EMAIL")
                .hasMessageNotContaining("ClaveSecreta123");
    }

    @Test
    void US_AUTH_05_CA4_unaContrasenaInvalidaImpideArrancarSinRepetirla() {
        assertThat(startupFailure("auth.admin.email=invalida@seed.test", "auth.admin.password=corta"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("ADMIN_PASSWORD debe tener entre 8 y 72 caracteres")
                .hasMessageNotContaining("corta");
    }

    @Test
    void borde_unEmailInvalidoImpideArrancar() {
        assertThat(startupFailure("auth.admin.email=esto-no-es-un-email", "auth.admin.password=ClaveAdmin123"))
                .hasMessageContaining("ADMIN_EMAIL no es un email válido")
                .hasMessageNotContaining("esto-no-es-un-email");
    }

    @Test
    void borde_conLasVariablesVaciasElServicioArranca() {
        // es lo que llega cuando ADMIN_EMAIL y ADMIN_PASSWORD existen en el entorno pero sin valor (p. ej. desde un .env)
        try (ConfigurableApplicationContext context = start("auth.admin.email=", "auth.admin.password=")) {
            assertThat(context.isRunning()).isTrue();
        }
    }
}
