package com.proyecto.auth.config;

import com.proyecto.auth.domain.Role;
import com.proyecto.auth.domain.User;
import com.proyecto.auth.repository.UserRepository;
import com.proyecto.auth.web.RegisterRequest;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validator;
import java.time.Clock;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * RN-AUTH-03: al arrancar crea el ADMIN inicial si ADMIN_EMAIL y ADMIN_PASSWORD están definidas. Solo crea: si el email
 * ya existe no lo toca (ni promueve ni cambia la contraseña). Si solo hay una de las dos o los valores no cumplen
 * RN-AUTH-01/02, lanza y el servicio no arranca. Los mensajes y logs nunca llevan la contraseña ni lo que se recibió.
 */
@Component
public class AdminSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminSeeder.class);

    private final UserRepository users;
    private final PasswordEncoder encoder;
    private final Clock clock;
    private final Validator validator;
    private final AdminProperties properties;

    public AdminSeeder(UserRepository users, PasswordEncoder encoder, Clock clock, Validator validator,
                       AdminProperties properties) {
        this.users = users;
        this.encoder = encoder;
        this.clock = clock;
        this.validator = validator;
        this.properties = properties;
    }

    // Sin @Transactional a propósito: si dos instancias arrancan a la vez, el UNIQUE de email hace fallar a una y
    // ese fallo se trata como "ya existe"; dentro de una transacción mayor ya habría marcado todo como rollback.
    @Override
    public void run(ApplicationArguments args) {
        boolean hasEmail = properties.email() != null && !properties.email().isEmpty();
        boolean hasPassword = properties.password() != null && !properties.password().isEmpty();
        if (!hasEmail && !hasPassword) {
            return;
        }
        if (hasEmail != hasPassword) {
            throw new IllegalStateException("ADMIN_EMAIL y ADMIN_PASSWORD se definen juntas o ninguna; falta "
                    + (hasEmail ? "ADMIN_PASSWORD" : "ADMIN_EMAIL"));
        }
        RegisterRequest admin = new RegisterRequest(properties.email(), properties.password());
        Set<ConstraintViolation<RegisterRequest>> violations = validator.validate(admin);
        if (!violations.isEmpty()) {
            throw new IllegalStateException("El ADMIN inicial está mal configurado: " + describe(violations));
        }
        if (users.existsByEmail(admin.email())) {
            log.info("El ADMIN inicial {} ya existe: no se modifica", admin.email());
            return;
        }
        try {
            users.saveAndFlush(new User(UUID.randomUUID(), admin.email(), encoder.encode(admin.password()),
                    Role.ADMIN, clock.instant()));
            log.info("ADMIN inicial creado: {}", admin.email());
        } catch (DataIntegrityViolationException e) { // otra instancia lo creó entre la comprobación y el guardado
            log.info("El ADMIN inicial {} ya existe: no se modifica", admin.email());
        }
    }

    /** Solo el campo y la regla incumplida (texto fijo de la anotación), nunca el valor. */
    private static String describe(Set<ConstraintViolation<RegisterRequest>> violations) {
        return violations.stream()
                .map(v -> ("email".equals(v.getPropertyPath().toString()) ? "ADMIN_EMAIL " : "ADMIN_PASSWORD ") + v.getMessage())
                .sorted()
                .collect(Collectors.joining("; "));
    }
}
