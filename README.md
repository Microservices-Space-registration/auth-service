# auth-service

Registro, login y emisión de tokens del sistema de reservas de espacios. Firma el access token con **RS256** (clave privada solo aquí) y guarda solo hashes de los refresh tokens.

- Stack: Java 17, Spring Boot 3.3, PostgreSQL (Flyway), jjwt, springdoc-openapi.
- Documentación, historias y reglas de negocio: [project-docs](https://github.com/Microservices-Space-registration/project-docs) (reglas `RN-AUTH-*`).
- Historias: [US-AUTH-01](https://github.com/Microservices-Space-registration/auth-service/issues/1), [US-AUTH-02](https://github.com/Microservices-Space-registration/auth-service/issues/2).
