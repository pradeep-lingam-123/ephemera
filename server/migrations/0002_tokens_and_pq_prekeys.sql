-- Session tokens (PROTOCOL.md 10.2) and post-quantum prekeys (3.3).

-- A token is 32 random bytes handed to the client once. Only its SHA-256 is
-- stored, so a database dump yields nothing that can be presented (T-19).
-- The hash is unique and unguessable, so it is the primary key.
CREATE TABLE auth_tokens (
    token_hash  BYTEA       PRIMARY KEY,
    -- account_id, not username: known at issue time, and the foreign key
    -- cascades when an account is deleted, unlike auth_challenges.
    account_id  UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expires_at  TIMESTAMPTZ NOT NULL,

    CONSTRAINT token_hash_len CHECK (octet_length(token_hash) = 32)
);

-- The sweeper deletes by expiry.
CREATE INDEX auth_tokens_expiry ON auth_tokens (expires_at);
-- Revoking every session for one account (for example on identity change)
-- looks tokens up by account.
CREATE INDEX auth_tokens_account ON auth_tokens (account_id);

-- ML-KEM-768 prekeys. kind 1 = last-resort (reused until rotated),
-- kind 2 = one-time (deleted on issue, never reissued, T-3).
CREATE TABLE pq_prekeys (
    account_id  UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    pq_id       BIGINT      NOT NULL,
    kind        SMALLINT    NOT NULL,
    pq_pub      BYTEA       NOT NULL,
    pq_sig      BYTEA       NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- ids are unique across both kinds, so a responder finds the key from
    -- pq_id alone (PROTOCOL.md 3.3).
    PRIMARY KEY (account_id, pq_id),
    CONSTRAINT pq_kind_valid CHECK (kind IN (1, 2)),
    CONSTRAINT pq_pub_len    CHECK (octet_length(pq_pub) = 1184),
    CONSTRAINT pq_sig_len    CHECK (octet_length(pq_sig) = 64)
);

-- At most one last-resort key per account.
CREATE UNIQUE INDEX pq_prekeys_one_last_resort ON pq_prekeys (account_id) WHERE kind = 1;
