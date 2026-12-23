package com.proyecto.auth.service;

public class EmailAlreadyExistsException extends RuntimeException {
    public EmailAlreadyExistsException() {
        super("Ya existe una cuenta con ese email");
    }
}
