CREATE TABLE citadel_state.native_key_schema (
 singleton boolean PRIMARY KEY CHECK(singleton),
 version integer NOT NULL CHECK(version=1)
);
INSERT INTO citadel_state.native_key_schema VALUES(true,1);
CREATE TABLE citadel_state.native_key_authorities (
 namespace bytea PRIMARY KEY,
 revision bigint NOT NULL CHECK(revision>=0),
 payload bytea NOT NULL CHECK(octet_length(payload)<=16777216),
 deployment text NOT NULL,
 checkpoint_id text NOT NULL,
 canary text NOT NULL CHECK(octet_length(canary)<=2048)
);