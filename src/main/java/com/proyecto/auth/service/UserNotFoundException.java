package com.proyecto.auth.service;

public class UserNotFoundException extends RuntimeException {
    public UserNotFoundException() {
        super("No existe un usuario con ese id");
    }
}
