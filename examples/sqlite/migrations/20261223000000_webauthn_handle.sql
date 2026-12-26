-- The WebAuthn user handle of a user: the opaque id every passkey of the
-- user carries, and the one a login without a username names the user by.
-- A passkey registration mints it for a user who has none and stores it once.
-- Two users never share one.
ALTER TABLE users ADD COLUMN webauthn_id TEXT;

CREATE UNIQUE INDEX users_webauthn_id ON users(webauthn_id) WHERE webauthn_id IS NOT NULL;
