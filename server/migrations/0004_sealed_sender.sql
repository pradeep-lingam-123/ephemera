-- Sealed sender (PROTOCOL.md 15). The relay keeps no record of who sent an
-- envelope or a blob: senders are known only for the moment a request is
-- authenticated, for the in-memory rate limit. Their indexes go with them.
ALTER TABLE envelopes DROP COLUMN sender_id;
ALTER TABLE blobs DROP COLUMN sender_id;

-- The relay's certificate key (15.2). One row, generated on first start and
-- never rotated in place: clients pin the public half.
CREATE TABLE relay_keys (
    id          INT         PRIMARY KEY CHECK (id = 1),
    seed        BYTEA       NOT NULL CHECK (octet_length(seed) = 32),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
