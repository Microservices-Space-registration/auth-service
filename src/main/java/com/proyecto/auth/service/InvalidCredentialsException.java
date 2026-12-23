package com.proyecto.auth.service;

/** Mismo mensaje para email inexistente y contraseña incorrecta (RN-AUTH-04). */
public class InvalidCredentialsException extends RuntimeException {
    public InvalidCredentialsException() {
        super("Email o contraseña incorrectos");
    }
}
