-- A user's connected Gmail mailbox: one per user. The address and the OAuth
-- refresh token are encrypted by the application (AES-256-GCM, gyre_crypto),
-- each bound to this user and column, so a database copy can't read them and
-- a value moved to another row won't decrypt. Deleting the user deletes it.
CREATE TABLE gmail_accounts (
    user_id UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    email_enc BYTEA NOT NULL,
    refresh_token_enc BYTEA NOT NULL,
    connected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Google stopped accepting the refresh token: connect again.
    needs_reconnect BOOLEAN NOT NULL DEFAULT false
);
