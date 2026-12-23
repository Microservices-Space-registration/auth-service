package com.proyecto.auth.service;

public class ForbiddenException extends RuntimeException {
    public ForbiddenException() {
        super("Solo un ADMIN puede hacer esto");
    }
}
