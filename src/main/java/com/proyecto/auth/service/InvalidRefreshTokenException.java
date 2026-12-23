package com.proyecto.auth.service;

/** Mismo mensaje para token inexistente, vencido, usado o revocado: no se revela el motivo (RN-AUTH-08). */
public class InvalidRefreshTokenException extends RuntimeException {
    public InvalidRefreshTokenException() {
        super("Refresh token inválido, vencido o revocado");
    }
}
