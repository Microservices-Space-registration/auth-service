package com.proyecto.auth.service;

import com.proyecto.auth.domain.Role;
import com.proyecto.auth.domain.User;
import com.proyecto.auth.repository.UserRepository;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class UserRoleService {

    private static final Logger log = LoggerFactory.getLogger(UserRoleService.class);

    private final UserRepository users;

    public UserRoleService(UserRepository users) {
        this.users = users;
    }

    /**
     * RN-AUTH-03: ADMIN solo lo asigna otro ADMIN. El rol de quien llama es el que dice el gateway (RN-AUTH-10), así
     * que el access token que ya tuviera el afectado conserva el rol anterior hasta que venza; los siguientes
     * (login, renovación) leen el rol de la base. Se comprueba el rol antes de buscar al usuario para que un USER no
     * pueda averiguar qué ids existen. La fila se bloquea para no pisar los fallos de login que se guarden a la vez.
     */
    @Transactional
    public User changeRole(CallerIdentity caller, UUID userId, Role role) {
        if (caller.role() != Role.ADMIN) {
            throw new ForbiddenException();
        }
        User user = users.findByIdForUpdate(userId).orElseThrow(UserNotFoundException::new);
        user.changeRole(role);
        log.info("El ADMIN {} dejó al usuario {} con el rol {}", caller.userId(), userId, role);
        return user;
    }
}
