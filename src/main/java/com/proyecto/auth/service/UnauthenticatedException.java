package com.proyecto.auth.service;

/** Faltan las cabeceras de identidad del gateway o no son válidas. No se repite lo recibido. */
public class UnauthenticatedException extends RuntimeException {
    public UnauthenticatedException() {
        super("Falta la identidad del usuario o no es válida");
    }
}
