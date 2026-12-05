-- Store-and-forward delivery and blob ownership (PROTOCOL.md 10.3, 10.4).

-- The relay already knows who sent each envelope (it authenticated them), and
-- the recipient needs to know which session an envelope belongs to. The
-- column is deleted with the row on acknowledgement (T-19). Sealed sender
-- would remove it (R-3).
ALTER TABLE envelopes
    ADD COLUMN sender_id UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE;

-- Blobs carry their uploader so per-sender quotas can be enforced, and an
-- expiry so nothing outlives its delivery window.
ALTER TABLE blobs
    ADD COLUMN sender_id  UUID        NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    ADD COLUMN size_bytes BIGINT      NOT NULL,
    ADD COLUMN expires_at TIMESTAMPTZ NOT NULL DEFAULT now() + interval '30 days';

CREATE INDEX envelopes_created ON envelopes (created_at);
CREATE INDEX blobs_consumed ON blobs (state, consumed_at);
CREATE INDEX blobs_expiry ON blobs (expires_at);
