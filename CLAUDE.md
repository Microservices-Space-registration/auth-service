# CLAUDE.md: auth-service

Las reglas de negocio, historias, arquitectura y convenciones de todo el sistema están en el repo hermano `project-docs`: lee su `CLAUDE.md` primero y trabaja una historia por rama y PR (flujo y definición de hecho allí).

Lo propio de este repo:
- Es la única pieza con la clave **privada** JWT (`JWT_PRIVATE_KEY_FILE`); nunca se commitea ni se registra en logs.
- Nunca registrar ni devolver contraseñas o refresh tokens; en la base solo van hashes.
- Login fallido: mismo 401 para email inexistente y contraseña incorrecta (RN-AUTH-04).
- `mvn test` para pruebas; `mvn verify` en CI (Testcontainers necesita Docker).
