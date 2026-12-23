package com.proyecto.auth.config;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

/** Lee la clave privada RSA (PEM PKCS#8). Falla al arrancar si falta o es inválida: sin clave no se puede firmar. */
final class PemKeys {

    private static final String BEGIN = "-----BEGIN PRIVATE KEY-----";
    private static final String END = "-----END PRIVATE KEY-----";
    private static final int MIN_BITS = 2048;

    private PemKeys() {
    }

    static PrivateKey readPrivateKey(Path file) {
        String pem;
        try {
            pem = Files.readString(file);
        } catch (IOException e) {
            throw new IllegalStateException("No se puede leer la clave privada JWT en " + file
                    + " (genérela con scripts/generate-keys.sh de project-docs)", e);
        }
        if (!pem.contains(BEGIN) || !pem.contains(END)) {
            throw new IllegalStateException("La clave privada JWT debe ser un PEM PKCS#8 ('" + BEGIN + "')");
        }
        try {
            String base64 = pem.substring(pem.indexOf(BEGIN) + BEGIN.length(), pem.indexOf(END)).replaceAll("\\s", "");
            PrivateKey key = KeyFactory.getInstance("RSA")
                    .generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(base64)));
            if (((RSAPrivateKey) key).getModulus().bitLength() < MIN_BITS) {
                throw new IllegalStateException("La clave privada JWT debe tener al menos " + MIN_BITS + " bits");
            }
            return key;
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("La clave privada JWT no es una clave RSA PKCS#8 válida", e);
        }
    }
}
