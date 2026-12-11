CREATE TABLE citadel_state.catalog_schema (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version integer NOT NULL
);
INSERT INTO citadel_state.catalog_schema (version) VALUES (2);
CREATE TABLE citadel_state.catalog_enrollments (
    namespace bytea PRIMARY KEY REFERENCES citadel_state.replay_namespaces(namespace),
    checkpoint_id text
);
CREATE TABLE citadel_state.catalogs (
    namespace bytea PRIMARY KEY REFERENCES citadel_state.replay_namespaces(namespace),
    revision bigint NOT NULL CHECK (revision >= 0),
    payload bytea NOT NULL CHECK (octet_length(payload) <= 16777216)
);
CREATE TABLE citadel_state.catalog_operations (
    namespace bytea NOT NULL REFERENCES citadel_state.catalogs(namespace),
    principal text NOT NULL,
    tenant text NOT NULL,
    operation_id text NOT NULL,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    status smallint NOT NULL CHECK (status IN (200, 201)),
    response bytea NOT NULL CHECK (octet_length(response) <= 1048576),
    PRIMARY KEY (namespace, principal, tenant, operation_id)
);
CREATE TABLE citadel_state.catalog_outbox (
    namespace bytea NOT NULL REFERENCES citadel_state.catalogs(namespace),
    event_id text NOT NULL,
    tenant text NOT NULL,
    principal text NOT NULL,
    operation_id text NOT NULL,
    catalog_revision bigint NOT NULL,
    event_type text NOT NULL,
    payload bytea NOT NULL CHECK (octet_length(payload) <= 1048576),
    lease_owner text,
    lease_token bytea,
    lease_until timestamptz,
    acknowledged_at timestamptz,
    PRIMARY KEY (namespace, event_id),
    UNIQUE (namespace, principal, tenant, operation_id)
);
CREATE INDEX catalog_outbox_delivery ON citadel_state.catalog_outbox (namespace, tenant, catalog_revision)
WHERE acknowledged_at IS NULL;
