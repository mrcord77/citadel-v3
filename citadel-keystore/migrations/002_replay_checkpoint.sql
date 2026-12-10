ALTER TABLE citadel_state.replay_namespaces
    ADD COLUMN checkpoint_id text,
    ADD COLUMN checkpoint_revision bigint NOT NULL DEFAULT 0 CHECK (checkpoint_revision >= 0),
    ADD COLUMN checkpoint_token bytea NOT NULL DEFAULT decode(repeat('00',32),'hex') CHECK (octet_length(checkpoint_token) = 32);
UPDATE citadel_state.schema_version SET version=2 WHERE component='replay';
