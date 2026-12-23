# auth-service

Registro, login, renovación de sesión y emisión de tokens del sistema de reservas de espacios. Firma el access token con **RS256** (clave privada solo aquí) y guarda solo hashes de los refresh tokens.

- Stack: Java 17, Spring Boot 3.3, PostgreSQL (Flyway), jjwt, springdoc-openapi.
- Documentación, historias y reglas de negocio: [project-docs](https://github.com/Microservices-Space-registration/project-docs) (reglas `RN-AUTH-*`, [ADR-0008](https://github.com/Microservices-Space-registration/project-docs/blob/main/docs/adr/0008-refresh-token-en-cookie-httponly.md)).
- Historias: [US-AUTH-01](https://github.com/Microservices-Space-registration/auth-service/issues/1), [US-AUTH-02](https://github.com/Microservices-Space-registration/auth-service/issues/2), [US-AUTH-03](https://github.com/Microservices-Space-registration/auth-service/issues/3), [US-AUTH-04](https://github.com/Microservices-Space-registration/auth-service/issues/4), [US-AUTH-05](https://github.com/Microservices-Space-registration/auth-service/issues/5).

## Endpoints

El gateway los publica bajo `/api/auth/...`; el servicio los recibe sin `/api`. Swagger UI en `/swagger-ui.html`, contrato en `/v3/api-docs`. Los errores son `application/problem+json`.

| Método y ruta | Qué hace |
|---|---|
| `POST /auth/register` | Crea una cuenta con rol `USER` y devuelve la sesión (201). |
| `POST /auth/login` | Inicia sesión (200). Cinco fallos seguidos bloquean la cuenta 15 minutos (423 + `Retry-After`). |
| `POST /auth/refresh` | Cambia un refresh token vigente por un access token y un refresh token nuevos (rotación). 401 si no sirve; si estaba usado o revocado se revoca toda su familia. |
| `POST /auth/logout` | Cierra la sesión: revoca la familia del refresh token y borra la cookie. 204 (idempotente) aunque el token no exista, haya vencido o no se envíe; solo falla por la forma del cuerpo (JSON malformado 400, no JSON 415). No pide access token. |
| `PUT /auth/users/{id}/role` | Cambia el rol de un usuario (`{"role": "USER"}` o `{"role": "ADMIN"}`). Solo un ADMIN: el servicio lee `X-User-Id` y `X-User-Role`, que pone el gateway. Sin ellas 401; quien llama no es ADMIN 403; id inexistente 404; id o rol mal formados 400. El rol nuevo llega a los tokens que se emitan desde ahora (login y renovación); el access token vigente lo conserva hasta que vence (15 min). |

`register`, `login` y `refresh` responden `{"accessToken","refreshToken","tokenType":"Bearer","expiresIn":900}` y **además** ponen el refresh token en la cookie `refresh_token` (`HttpOnly; SameSite=Strict; Path=/api/auth; Max-Age=604800`, y `Secure` según configuración). `refresh` y `logout` leen el token de esa cookie o, si no hay cookie, del cuerpo `{"refreshToken": "…"}`; si llegan ambos manda la cookie. `logout` responde 204 sin cuerpo y manda la misma cookie vacía con `Max-Age=0` para que el navegador la borre.

## Configuración (variables de entorno)

| Variable | Para qué | Por defecto |
|---|---|---|
| `AUTH_DB_URL`, `AUTH_DB_USER`, `AUTH_DB_PASSWORD` | PostgreSQL (la contraseña es obligatoria) | `jdbc:postgresql://postgres:5432/authdb`, `auth` |
| `JWT_PRIVATE_KEY_FILE` | PEM PKCS#8 con la clave privada RS256 | `/run/secrets/jwt_private.pem` |
| `COOKIE_SECURE` | Atributo `Secure` de la cookie `refresh_token`; en desarrollo sobre http debe ser `false` | `true` |
| `AUTH_COOKIE_PATH` | `Path` de la cookie; debe coincidir con la ruta pública del gateway | `/api/auth` |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | ADMIN inicial (RN-AUTH-03): si ambas están definidas y no existe un usuario con ese email, se crea con rol `ADMIN` al arrancar. Se definen juntas o ninguna; con una sola, o con valores que no cumplen RN-AUTH-01/02 (contraseña de 8 a 72 caracteres y 72 bytes), el servicio no arranca. Si el email ya existe no se toca (no se promueve ni se cambia su contraseña). La contraseña no se registra en logs | vacías: sin seed |
