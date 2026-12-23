package com.proyecto.auth.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.proyecto.auth.TestKeys;
import java.nio.file.Path;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;

class PemKeysTest {

    @Test
    void leeUnaClavePrivadaPkcs8Valida() {
        KeyPair pair = TestKeys.VALID;
        assertThat(PemKeys.readPrivateKey(TestKeys.writePrivateKey(pair)).getEncoded())
                .isEqualTo(pair.getPrivate().getEncoded());
    }

    @Test
    void aceptaLaClaveDeExactamente2048Bits() {
        assertThat(PemKeys.readPrivateKey(TestKeys.writePrivateKey(TestKeys.generate(2048)))).isNotNull();
    }

    @Test
    void falla_siElArchivoNoExiste() {
        assertThatThrownBy(() -> PemKeys.readPrivateKey(Path.of("no-existe.pem")))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("generate-keys.sh");
    }

    @Test
    void falla_siNoEsUnPem() {
        assertThatThrownBy(() -> PemKeys.readPrivateKey(TestKeys.write("hola")))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("PKCS#8");
    }

    @Test
    void falla_siEsUnaClavePublica() {
        String publica = TestKeys.pem("PUBLIC KEY", TestKeys.VALID.getPublic().getEncoded());
        assertThatThrownBy(() -> PemKeys.readPrivateKey(TestKeys.write(publica)))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void falla_siElContenidoNoEsBase64() {
        String malo = "-----BEGIN PRIVATE KEY-----\n@@@@\n-----END PRIVATE KEY-----\n";
        assertThatThrownBy(() -> PemKeys.readPrivateKey(TestKeys.write(malo)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("válida");
    }

    @Test
    void falla_siElBase64NoEsUnaClaveRsa() {
        String malo = TestKeys.pem("PRIVATE KEY", new byte[] {1, 2, 3});
        assertThatThrownBy(() -> PemKeys.readPrivateKey(TestKeys.write(malo)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("válida");
    }

    @Test
    void rechazaClavesDeMenosDe2048Bits() {
        assertThatThrownBy(() -> PemKeys.readPrivateKey(TestKeys.writePrivateKey(TestKeys.generate(1024))))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("2048");
    }
}
