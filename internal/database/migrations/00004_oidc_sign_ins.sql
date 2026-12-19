-- +goose Up
ALTER TABLE oidc_auth_requests ADD COLUMN replayed_at timestamptz;

-- Keep only what the provider needs to validate another presentation of a code.
CREATE TABLE oidc_sign_ins (
    id uuid PRIMARY KEY,
    request_id text NOT NULL UNIQUE,
    code_hash text NOT NULL UNIQUE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id text NOT NULL,
    redirect_uri text NOT NULL,
    code_challenge text NOT NULL,
    code_challenge_method text NOT NULL,
    scopes text NOT NULL,
    response_type text NOT NULL,
    auth_time timestamptz NOT NULL,
    state text NOT NULL DEFAULT 'issuing' CHECK (state IN ('issuing', 'issued')),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    access_expires_at timestamptz NOT NULL,
    refresh_expires_at timestamptz,
    retain_until timestamptz NOT NULL
);
CREATE INDEX oidc_sign_ins_retention_idx ON oidc_sign_ins (retain_until);
CREATE INDEX oidc_sign_ins_issuing_idx ON oidc_sign_ins (created_at) WHERE state = 'issuing';

CREATE TABLE oidc_access_tokens (
    jti uuid PRIMARY KEY,
    sign_in_id uuid NOT NULL REFERENCES oidc_sign_ins(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
CREATE INDEX oidc_access_tokens_sign_in_idx ON oidc_access_tokens (sign_in_id);
CREATE INDEX oidc_access_tokens_expiry_idx ON oidc_access_tokens (expires_at);

-- Legacy families have no recoverable code. Only explicit family cleanup can
-- remove their tokens. A sign-in cannot be dropped while it still has a family.
ALTER TABLE oidc_refresh_families
    ADD COLUMN sign_in_id uuid UNIQUE REFERENCES oidc_sign_ins(id);

-- +goose Down
-- The previous application cannot distinguish unsigned, staged families.
DELETE FROM oidc_refresh_families WHERE sign_in_id IN
    (SELECT id FROM oidc_sign_ins WHERE state = 'issuing');
ALTER TABLE oidc_refresh_families DROP COLUMN sign_in_id;
DROP TABLE oidc_access_tokens;
DROP TABLE oidc_sign_ins;
ALTER TABLE oidc_auth_requests DROP COLUMN replayed_at;
