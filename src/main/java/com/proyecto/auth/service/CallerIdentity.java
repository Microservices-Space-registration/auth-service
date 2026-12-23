package com.proyecto.auth.service;

import com.proyecto.auth.domain.Role;
import java.util.UUID;

/** Quién llama, según las cabeceras {@code X-User-Id} y {@code X-User-Role} que pone el gateway (RN-AUTH-10). */
public record CallerIdentity(UUID userId, Role role) {
}
