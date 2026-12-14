//! Shared resource metadata, operation receipts and leased outbox delivery.
use super::*;
use citadel_keystore::{
    postgres_replay::{PostgresReplayStore, StateTransaction},
    ReplayError,
};
use std::sync::Arc;
use subtle::ConstantTimeEq;
#[path = "catalog_checkpoint.rs"]
mod checkpoint;

pub(super) struct Database {
    connection: Arc<PostgresReplayStore>,
    namespace: Vec<u8>,
    checkpoint: Option<checkpoint::Checkpoint>,
}

#[derive(Clone)]
struct Stored {
    digest: Vec<u8>,
    status: u16,
    body: serde_json::Value,
}

fn unavailable() -> Response {
    failure(
        StatusCode::SERVICE_UNAVAILABLE,
        "transactional resource metadata unavailable",
    )
}
fn database_error() -> ReplayError {
    ReplayError::new("transactional resource metadata unavailable")
}

fn read_catalog(
    transaction: &mut StateTransaction<'_>,
    namespace: &[u8],
    lock: bool,
) -> Result<Catalog, ReplayError> {
    let statement = if lock {
        "SELECT revision,payload FROM citadel_state.catalogs WHERE namespace=$1
         AND EXISTS(SELECT 1 FROM citadel_state.catalog_enrollments WHERE namespace=$1) FOR UPDATE"
    } else {
        "SELECT revision,payload FROM citadel_state.catalogs WHERE namespace=$1
         AND EXISTS(SELECT 1 FROM citadel_state.catalog_enrollments WHERE namespace=$1)"
    };
    let row = transaction
        .query_opt(statement, &[&namespace])
        .map_err(|_| database_error())?
        .ok_or_else(database_error)?;
    let bytes: Vec<u8> = row.get(1);
    let mut catalog: Catalog = serde_json::from_slice(&bytes).map_err(|_| database_error())?;
    catalog.generation = row.get(0);
    if catalog.generation < 0 || bytes.len() > MAX_FILE_BYTES as usize {
        return Err(database_error());
    }
    validate_catalog(&catalog).map_err(|_| database_error())?;
    Ok(catalog)
}

fn receipt(
    transaction: &mut StateTransaction<'_>,
    namespace: &[u8],
    operation: &Operation,
) -> Result<Option<Stored>, ReplayError> {
    transaction
        .query_opt(
            "SELECT request_digest,status,response FROM citadel_state.catalog_operations
        WHERE namespace=$1 AND principal=$2 AND tenant=$3 AND operation_id=$4",
            &[
                &namespace,
                &operation.principal,
                &operation.tenant,
                &operation.id,
            ],
        )
        .map_err(|_| database_error())?
        .map(|row| {
            let status: i16 = row.get(1);
            if status != 200 && status != 201 {
                return Err(database_error());
            }
            let body = serde_json::from_slice::<serde_json::Value>(&row.get::<_, Vec<u8>>(2))
                .map_err(|_| database_error())?;
            Ok(Stored {
                digest: row.get(0),
                status: status as u16,
                body,
            })
        })
        .transpose()
}

impl Database {
    pub fn connect() -> Result<Self, String> {
        let connection = PostgresReplayStore::from_env().map_err(|error| error.to_string())?;
        let namespace =
            hex::decode(connection.state_identity().0).map_err(|_| "invalid state identity")?;
        Ok(Self {
            connection: Arc::new(connection),
            namespace,
            checkpoint: checkpoint::Checkpoint::configured()?,
        })
    }

    pub fn initialize() -> Result<(), String> {
        let database = Self::connect()?;
        let namespace = database.namespace.clone();
        let empty = serde_json::to_vec(&Catalog {
            schema_version: 1,
            imports: BTreeMap::new(),
            handles: BTreeMap::new(),
            creations: BTreeMap::new(),
            resources: BTreeMap::new(),
            generation: 0,
        })
        .map_err(|_| "cannot encode initial catalog")?;
        let checkpoint = database.checkpoint.clone();
        let identity = database.connection.state_identity();
        database.connection.state_transaction(move |transaction| {
            transaction.execute("SELECT pg_advisory_xact_lock(86184004311002)", &[]).map_err(|_| database_error())?;
            let exists: bool = transaction.query_one("SELECT to_regclass('citadel_state.catalog_schema') IS NOT NULL", &[])
                .map_err(|_| database_error())?.get(0);
            if !exists {
                let partial: bool = transaction.query_one("SELECT to_regclass('citadel_state.catalogs') IS NOT NULL
                    OR to_regclass('citadel_state.catalog_operations') IS NOT NULL
                    OR to_regclass('citadel_state.catalog_outbox') IS NOT NULL
                    OR to_regclass('citadel_state.catalog_enrollments') IS NOT NULL", &[]).map_err(|_| database_error())?.get(0);
                if partial { return Err(database_error()); }
                transaction.batch_execute(include_str!("catalog_schema.sql")).map_err(|_| database_error())?;
            }
            let version: i32 = transaction.query_one("SELECT version FROM citadel_state.catalog_schema WHERE singleton=true", &[])
                .map_err(|_| database_error())?.get(0);
            if version == 1 {
                transaction.batch_execute("ALTER TABLE citadel_state.catalog_enrollments ADD COLUMN checkpoint_id text; UPDATE citadel_state.catalog_schema SET version=2 WHERE singleton=true")
                    .map_err(|_| database_error())?;
            }
            // Version 3 fences older writers that do not advance the retained
            // catalog generation when changing delivery leases or acknowledgements.
            // Preserve all existing rows and checkpoint identities.
            if version == 1 || version == 2 {
                transaction.execute("UPDATE citadel_state.catalog_schema SET version=3 WHERE singleton=true", &[])
                    .map_err(|_| database_error())?;
            }
            Self::validate(transaction)?;
            let enrolled = transaction.query_opt("SELECT namespace FROM citadel_state.catalog_enrollments WHERE namespace=$1", &[&&namespace[..]])
                .map_err(|_| database_error())?.is_some();
            if !enrolled {
                if transaction.query_opt("SELECT namespace FROM citadel_state.catalogs WHERE namespace=$1", &[&&namespace[..]])
                    .map_err(|_| database_error())?.is_some() { return Err(database_error()); }
                transaction.execute("INSERT INTO citadel_state.catalog_enrollments (namespace) VALUES ($1)", &[&&namespace[..]])
                    .map_err(|_| database_error())?;
                transaction.execute("INSERT INTO citadel_state.catalogs (namespace,revision,payload) VALUES ($1,0,$2)", &[&&namespace[..], &empty])
                    .map_err(|_| database_error())?;
            }
            let catalog = read_catalog(transaction, &namespace, true)?;
            let enrolled_checkpoint: Option<String> = transaction.query_one(
                "SELECT checkpoint_id FROM citadel_state.catalog_enrollments WHERE namespace=$1", &[&&namespace[..]])
                .map_err(|_| database_error())?.get(0);
            match checkpoint {
                Some(checkpoint) => {
                    let mut locked = checkpoint.lock(true)?;
                    let id = locked.enroll(&identity, enrolled_checkpoint.as_deref(), &catalog)?;
                    transaction.execute("UPDATE citadel_state.catalog_enrollments SET checkpoint_id=$2 WHERE namespace=$1", &[&&namespace[..], &id])
                        .map_err(|_| database_error())?;
                    // Hold the checkpoint lease through the database commit.
                    Ok(Some(locked))
                }
                None if enrolled_checkpoint.is_some() => Err(database_error()),
                None => Ok(None),
            }
        }).map(|_| ()).map_err(|error| error.to_string())
    }

    fn validate(transaction: &mut StateTransaction<'_>) -> Result<(), ReplayError> {
        let version: i32 = transaction
            .query_one(
                "SELECT version FROM citadel_state.catalog_schema WHERE singleton=true",
                &[],
            )
            .map_err(|_| database_error())?
            .get(0);
        if version != 3 {
            return Err(database_error());
        }
        transaction
            .query(
                "SELECT namespace,revision,payload FROM citadel_state.catalogs LIMIT 0",
                &[],
            )
            .map_err(|_| database_error())?;
        transaction
            .query(
                "SELECT namespace,checkpoint_id FROM citadel_state.catalog_enrollments LIMIT 0",
                &[],
            )
            .map_err(|_| database_error())?;
        transaction.query("SELECT namespace,principal,tenant,operation_id,request_digest,status,response FROM citadel_state.catalog_operations LIMIT 0", &[])
            .map_err(|_| database_error())?;
        transaction.query("SELECT namespace,event_id,tenant,principal,operation_id,catalog_revision,event_type,payload,lease_owner,lease_token,lease_until,acknowledged_at
            FROM citadel_state.catalog_outbox LIMIT 0", &[]).map_err(|_| database_error())?;
        Ok(())
    }

    pub fn bind(&self, path: &FsPath) -> Result<(), String> {
        let (namespace, authority) = self.connection.state_identity();
        let mut expected = serde_json::json!({"backend":"postgres","version":1,"namespace":namespace,"authority":authority});
        if let Some(checkpoint) = &self.checkpoint {
            expected["checkpoint_path"] = serde_json::json!(checkpoint.path());
        }
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                if !metadata.is_file() || metadata.len() > 1024 {
                    return Err("invalid PostgreSQL catalog binding".into());
                }
                let actual: serde_json::Value = serde_json::from_slice(
                    &std::fs::read(path).map_err(|_| "catalog binding unavailable")?,
                )
                .map_err(|_| "invalid PostgreSQL catalog binding")?;
                if actual != expected {
                    let mut previous = expected.clone();
                    previous
                        .as_object_mut()
                        .ok_or("invalid catalog binding")?
                        .remove("checkpoint_path");
                    if self.checkpoint.is_some() && actual == previous {
                        // load() already verified the database enrollment and
                        // retained checkpoint before an existing local binding
                        // acquires its checkpoint configuration.
                        return persist(
                            path,
                            &serde_json::to_vec(&expected)
                                .map_err(|_| "cannot encode catalog binding")?,
                        );
                    }
                    return Err("catalog deployment identity differs or historical catalog requires migration".into());
                }
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => persist(
                path,
                &serde_json::to_vec(&expected).map_err(|_| "cannot encode catalog binding")?,
            ),
            Err(_) => Err("catalog binding unavailable".into()),
        }
    }

    fn transaction<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut StateTransaction<'_>) -> Result<T, ReplayError> + Send + 'static,
    ) -> Result<T, ReplayError> {
        let namespace = self.namespace.clone();
        let identity = self.connection.state_identity();
        let locked = self
            .checkpoint
            .as_ref()
            .map(|checkpoint| checkpoint.lock(false))
            .transpose()?;
        let (value, catalog, mut locked) = self.connection.state_transaction(move |transaction| {
            Self::validate(transaction)?;
            let expected: Option<String> = transaction.query_one(
                "SELECT checkpoint_id FROM citadel_state.catalog_enrollments WHERE namespace=$1", &[&&namespace[..]])
                .map_err(|_| database_error())?.get(0);
            match &locked {
                Some(checkpoint) => {
                    let catalog = read_catalog(transaction, &namespace, true)?;
                    checkpoint.check(&identity, expected.as_deref(), &catalog)?;
                }
                None if expected.is_some() => return Err(database_error()),
                None => (),
            }
            let value = operation(transaction)?;
            let catalog = locked.as_ref().map(|_| read_catalog(transaction, &namespace, false)).transpose()?;
            Ok((value, catalog, locked))
        })?;
        // The transaction has committed. Publish the retained generation before
        // a caller can receive a successful read, mutation or operation receipt.
        if let (Some(checkpoint), Some(catalog)) = (&mut locked, &catalog) {
            checkpoint.advance(catalog)?;
        }
        Ok(value)
    }

    pub fn load(&self) -> Result<Catalog, Response> {
        let namespace = self.namespace.clone();
        self.transaction(move |transaction| {
            Self::validate(transaction)?;
            read_catalog(transaction, &namespace, false)
        })
        .map_err(|_| unavailable())
    }

    pub fn prior(&self, operation: &Operation) -> Result<Option<Response>, Response> {
        let operation = operation.clone();
        let namespace = self.namespace.clone();
        let stored = self
            .transaction(move |transaction| {
                Self::validate(transaction)?;
                receipt(transaction, &namespace, &operation).map(|stored| (stored, operation))
            })
            .map_err(|_| unavailable())?;
        match stored {
            (Some(stored), operation) if stored.digest == operation.digest => Ok(Some(
                (
                    StatusCode::from_u16(stored.status).expect("validated status"),
                    Json(stored.body),
                )
                    .into_response(),
            )),
            (Some(_), _) => Err(failure(
                StatusCode::CONFLICT,
                "operation ID already has different content",
            )),
            (None, _) => Ok(None),
        }
    }

    pub fn publish(
        &self,
        next: Catalog,
        operation: Operation,
        status: StatusCode,
        body: serde_json::Value,
    ) -> Result<(Catalog, StatusCode, serde_json::Value), Response> {
        let bytes = serde_json::to_vec(&next).map_err(|_| unavailable())?;
        let response = serde_json::to_vec(&body).map_err(|_| unavailable())?;
        if bytes.len() > MAX_FILE_BYTES as usize || response.len() > 1024 * 1024 {
            return Err(failure(
                StatusCode::INSUFFICIENT_STORAGE,
                "transactional metadata capacity exceeded",
            ));
        }
        let namespace = self.namespace.clone();
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).map_err(|_| unavailable())?;
        let event_id = hex::encode(random);
        let outcome = self.transaction(move |transaction| {
            Self::validate(transaction)?;
            let current = read_catalog(transaction, &namespace, true)?;
            if let Some(stored) = receipt(transaction, &namespace, &operation)? {
                return Ok(if stored.digest == operation.digest { Ok((current, stored.status, stored.body)) }
                    else { Err((StatusCode::CONFLICT,"operation ID already has different content")) });
            }
            if current.generation != next.generation { return Ok(Err((StatusCode::CONFLICT,"shared catalog revision changed"))); }
            let count: i64 = transaction.query_one("SELECT count(*) FROM citadel_state.catalog_operations WHERE namespace=$1", &[&&namespace[..]])
                .map_err(|_| database_error())?.get(0);
            if count >= 10_000 { return Ok(Err((StatusCode::INSUFFICIENT_STORAGE,"operation ledger capacity exceeded"))); }
            let Some(generation) = current.generation.checked_add(1) else { return Ok(Err((StatusCode::CONFLICT,"catalog revision exhausted"))); };
            transaction.execute("UPDATE citadel_state.catalogs SET revision=$2,payload=$3 WHERE namespace=$1",
                                &[&&namespace[..], &generation, &bytes]).map_err(|_| database_error())?;
            transaction.execute("INSERT INTO citadel_state.catalog_operations (namespace,principal,tenant,operation_id,request_digest,status,response)
                VALUES ($1,$2,$3,$4,$5,$6,$7)", &[&&namespace[..], &operation.principal, &operation.tenant,
                &operation.id, &&operation.digest[..], &(status.as_u16() as i16), &response]).map_err(|_| database_error())?;
            let event_type = if status == StatusCode::CREATED { "resource.created" } else { "resource.updated" };
            transaction.execute("INSERT INTO citadel_state.catalog_outbox (namespace,event_id,tenant,principal,operation_id,catalog_revision,event_type,payload)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8)", &[&&namespace[..], &event_id, &operation.tenant,
                &operation.principal, &operation.id, &generation, &event_type, &response]).map_err(|_| database_error())?;
            let mut next = next;
            next.generation = generation;
            Ok(Ok((next, status.as_u16(), body)))
        }).map_err(|_| unavailable())?;
        outcome
            .map(|(catalog, status, body)| {
                (
                    catalog,
                    StatusCode::from_u16(status).expect("validated status"),
                    body,
                )
            })
            .map_err(|(status, message)| failure(status, message))
    }

    pub fn operation(
        &self,
        principal: String,
        tenant: String,
        id: String,
    ) -> Result<serde_json::Value, Response> {
        let namespace = self.namespace.clone();
        let operation = Operation {
            id: id.clone(),
            principal,
            tenant,
            digest: Vec::new(),
        };
        let stored = self
            .transaction(move |transaction| {
                Self::validate(transaction)?;
                receipt(transaction, &namespace, &operation)
            })
            .map_err(|_| unavailable())?
            .ok_or_else(|| failure(StatusCode::NOT_FOUND, "operation missing"))?;
        Ok(
            serde_json::json!({"operation_id":id,"status":"completed","response_status":stored.status,"response":stored.body}),
        )
    }

    pub fn claim(
        &self,
        tenant: String,
        owner: String,
        seconds: u32,
    ) -> Result<serde_json::Value, Response> {
        let namespace = self.namespace.clone();
        let mut token = [0u8; 16];
        getrandom::getrandom(&mut token).map_err(|_| unavailable())?;
        self.transaction(move |transaction| {
            Self::validate(transaction)?;
            // Use the same lock order as publication, including without a
            // configured checkpoint. The revision and lease commit together.
            let catalog = read_catalog(transaction, &namespace, true)?;
            let row = transaction.query_opt("WITH candidate AS (
                SELECT event_id FROM citadel_state.catalog_outbox
                WHERE namespace=$1 AND tenant=$2 AND acknowledged_at IS NULL
                  AND (lease_until IS NULL OR lease_until<=clock_timestamp())
                ORDER BY catalog_revision,event_id FOR UPDATE SKIP LOCKED LIMIT 1)
                UPDATE citadel_state.catalog_outbox AS events
                SET lease_owner=$3,lease_token=$4,lease_until=clock_timestamp()+$5*interval '1 second'
                FROM candidate WHERE events.namespace=$1 AND events.event_id=candidate.event_id
                RETURNING events.event_id,events.operation_id,events.event_type,events.payload,
                          EXTRACT(EPOCH FROM events.lease_until)::double precision",
                &[&&namespace[..], &tenant, &owner, &&token[..], &(seconds as f64)])
                .map_err(|_| database_error())?;
            match row {
                None => Ok(serde_json::json!({"event":null})),
                Some(row) => {
                    let payload: serde_json::Value = serde_json::from_slice(&row.get::<_,Vec<u8>>(3)).map_err(|_| database_error())?;
                    advance_delivery_revision(transaction, &namespace, catalog.generation)?;
                    Ok(serde_json::json!({"event": {"event_id":row.get::<_,String>(0),"operation_id":row.get::<_,String>(1),
                        "event_type":row.get::<_,String>(2),"payload":payload},"lease_token":hex::encode(token),
                        "lease_expires_at_unix":row.get::<_,f64>(4)}))
                }
            }
        }).map_err(|_| unavailable())
    }

    pub fn acknowledge(
        &self,
        tenant: String,
        owner: String,
        event_id: String,
        token: Vec<u8>,
    ) -> Result<(), Response> {
        let namespace = self.namespace.clone();
        let result = self.transaction(move |transaction| {
            Self::validate(transaction)?;
            let catalog = read_catalog(transaction, &namespace, true)?;
            let row = transaction.query_opt("SELECT lease_owner,lease_token,lease_until>clock_timestamp(),acknowledged_at IS NOT NULL
                FROM citadel_state.catalog_outbox WHERE namespace=$1 AND tenant=$2 AND event_id=$3 FOR UPDATE",
                &[&&namespace[..], &tenant, &event_id]).map_err(|_| database_error())?;
            let Some(row) = row else { return Ok(false); };
            let actual_token: Option<Vec<u8>> = row.get(1);
            let token_matches = actual_token.as_ref().is_some_and(|actual| bool::from(actual.ct_eq(&token)));
            if row.get::<_,Option<String>>(0).as_ref() != Some(&owner) || !token_matches { return Ok(false); }
            if row.get::<_,bool>(3) { return Ok(true); }
            if row.get::<_,Option<bool>>(2) != Some(true) { return Ok(false); }
            transaction.execute("UPDATE citadel_state.catalog_outbox SET acknowledged_at=clock_timestamp()
                WHERE namespace=$1 AND tenant=$2 AND event_id=$3", &[&&namespace[..], &tenant, &event_id])
                .map_err(|_| database_error())?;
            advance_delivery_revision(transaction, &namespace, catalog.generation)?;
            Ok(true)
        }).map_err(|_| unavailable())?;
        if result {
            Ok(())
        } else {
            Err(failure(
                StatusCode::CONFLICT,
                "outbox lease missing, expired or owned by another worker",
            ))
        }
    }
}

// Delivery does not change resource revisions or create operation receipts.
// Its durable state does change the namespace rollback floor. Overflow fails
// the transaction, so neither a lease nor an acknowledgement can commit alone.
fn advance_delivery_revision(
    transaction: &mut StateTransaction<'_>,
    namespace: &[u8],
    generation: i64,
) -> Result<(), ReplayError> {
    let next = generation.checked_add(1).ok_or_else(database_error)?;
    let changed = transaction
        .execute(
            "UPDATE citadel_state.catalogs SET revision=$2 WHERE namespace=$1 AND revision=$3",
            &[&namespace, &next, &generation],
        )
        .map_err(|_| database_error())?;
    if changed != 1 {
        return Err(database_error());
    }
    Ok(())
}
