package com.proyecto.auth.service;

import java.util.Locale;

public final class Emails {

    private Emails() {
    }

    /** RN-AUTH-01: minúsculas (independiente del idioma del sistema) y sin espacios en los extremos. */
    public static String normalize(String email) {
        return email == null ? null : email.trim().toLowerCase(Locale.ROOT);
    }
}
