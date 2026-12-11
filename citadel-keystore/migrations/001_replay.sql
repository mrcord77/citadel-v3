CREATE SCHEMA IF NOT EXISTS citadel_state;
CREATE TABLE IF NOT EXISTS citadel_state.schema_version (
    component text PRIMARY KEY,
    version integer NOT NULL
);
INSERT INTO citadel_state.schema_version (component, version)
VALUES ('replay', 1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS citadel_state.replay_namespaces (
    namespace bytea PRIMARY KEY CHECK (octet_length(namespace) = 32),
    authority bytea NOT NULL CHECK (octet_length(authority) = 16)
);
CREATE TABLE IF NOT EXISTS citadel_state.replay_claims (
    namespace bytea NOT NULL CHECK (octet_length(namespace) = 32),
    replay_key bytea NOT NULL CHECK (octet_length(replay_key) = 32),
    owner bytea NOT NULL CHECK (octet_length(owner) = 16),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (namespace, replay_key)
);
CREATE INDEX IF NOT EXISTS replay_claims_expiry
ON citadel_state.replay_claims (namespace, expires_at);
