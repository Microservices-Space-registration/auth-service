CREATE TABLE users (
    id              UUID         PRIMARY KEY,
    email           VARCHAR(254) NOT NULL UNIQUE,         -- RN-AUTH-01: ya normalizado
    password_hash   VARCHAR(100) NOT NULL,                -- RN-AUTH-02: BCrypt
    role            VARCHAR(20)  NOT NULL CHECK (role IN ('USER', 'ADMIN')),
    failed_attempts INT          NOT NULL DEFAULT 0,      -- RN-AUTH-05
    locked_until    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ  NOT NULL
);

-- RN-AUTH-07/08: solo el hash del refresh token; family_id agrupa la cadena de rotaciones.
CREATE TABLE refresh_tokens (
    id         UUID        PRIMARY KEY,
    user_id    UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    family_id  UUID        NOT NULL,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX refresh_tokens_family_idx ON refresh_tokens (family_id);
CREATE INDEX refresh_tokens_user_idx ON refresh_tokens (user_id);
