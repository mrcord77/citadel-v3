//! Optional operator-defined concurrency budgets shared by authenticated credential IDs.
use super::Scope;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tenant {
    tenant: String,
    max_active: usize,
    credentials: Vec<String>,
    #[serde(default)]
    operation_limits: Vec<OperationLimit>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationLimit {
    scope: Scope,
    max_active: usize,
}

struct TenantBudget {
    all: Arc<Semaphore>,
    operations: HashMap<Scope, Arc<Semaphore>>,
}

pub(super) struct TenantAdmission {
    by_credential: Option<HashMap<String, Arc<TenantBudget>>>,
}

pub(super) struct AdmissionPermit {
    _tenant: OwnedSemaphorePermit,
    _operation: Option<OwnedSemaphorePermit>,
}

pub(super) enum Denied {
    Unassigned,
    Busy,
}

impl TenantAdmission {
    pub(super) fn configured() -> Result<Self, &'static str> {
        match std::env::var("CITADEL_TENANT_ADMISSION_JSON") {
            Ok(json) => Self::parse(&json),
            Err(std::env::VarError::NotPresent) => Ok(Self {
                by_credential: None,
            }),
            Err(_) => Err("invalid configuration encoding"),
        }
    }

    fn parse(json: &str) -> Result<Self, &'static str> {
        if json.len() > 65536 {
            return Err("configuration too large");
        }
        let tenants: Vec<Tenant> =
            serde_json::from_str(json).map_err(|_| "invalid tenant configuration")?;
        let mut seen = HashSet::new();
        let mut ids = HashMap::new();
        for tenant in tenants {
            if tenant.tenant.trim().is_empty()
                || !seen.insert(tenant.tenant)
                || !(1..=super::MAX_IN_FLIGHT_REQUESTS).contains(&tenant.max_active)
                || tenant.credentials.is_empty()
            {
                return Err("invalid tenant or admission limit");
            }
            let mut operations = HashMap::new();
            for limit in tenant.operation_limits {
                if !(1..=tenant.max_active).contains(&limit.max_active)
                    || operations
                        .insert(limit.scope, Arc::new(Semaphore::new(limit.max_active)))
                        .is_some()
                {
                    return Err("invalid or duplicate tenant operation limit");
                }
            }
            let slots = Arc::new(TenantBudget {
                all: Arc::new(Semaphore::new(tenant.max_active)),
                operations,
            });
            for id in tenant.credentials {
                if !id.starts_with("ck_")
                    || id.trim() != id
                    || id.len() <= 3
                    || ids.insert(id, slots.clone()).is_some()
                {
                    return Err("invalid or duplicate credential ID");
                }
            }
        }
        Ok(Self {
            by_credential: Some(ids),
        })
    }

    pub(super) fn acquire(
        &self,
        id: &str,
        scope: &Scope,
    ) -> Result<Option<AdmissionPermit>, Denied> {
        let Some(ids) = &self.by_credential else {
            return Ok(None);
        };
        let slots = ids.get(id).ok_or(Denied::Unassigned)?;
        let take =
            |slots: &Arc<Semaphore>| slots.clone().try_acquire_owned().map_err(|_| Denied::Busy);
        let tenant = take(&slots.all)?;
        let operation = slots.operations.get(scope).map(take).transpose()?;
        Ok(Some(AdmissionPermit {
            _tenant: tenant,
            _operation: operation,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_ambiguous_and_invalid_budgets() {
        for invalid in [
            r#"[{"tenant":"a","max_active":0,"credentials":["ck_1"]}]"#,
            r#"[{"tenant":"a","max_active":129,"credentials":["ck_1"]}]"#,
            r#"[{"tenant":"a","max_active":1,"credentials":["ck_1","ck_1"]}]"#,
            r#"[{"tenant":"a","max_active":1,"credentials":["ck_1"]},{"tenant":"a","max_active":1,"credentials":["ck_2"]}]"#,
            r#"[{"tenant":"a","max_active":1,"credentials":["ck_1"]},{"tenant":"b","max_active":1,"credentials":["ck_1"]}]"#,
            r#"[{"tenant":"a","max_active":2,"credentials":["ck_1"],"operation_limits":[{"scope":"read","max_active":3}]}]"#,
            r#"[{"tenant":"a","max_active":2,"credentials":["ck_1"],"operation_limits":[{"scope":"unknown","max_active":1}]}]"#,
            r#"[{"tenant":"a","max_active":2,"credentials":["ck_1"],"operation_limits":[{"scope":"read","max_active":1},{"scope":"read","max_active":1}]}]"#,
        ] {
            assert!(TenantAdmission::parse(invalid).is_err());
        }
        assert!(matches!(
            TenantAdmission::parse("[]")
                .unwrap()
                .acquire("ck_bootstrap", &Scope::Read),
            Err(Denied::Unassigned)
        ));
    }
}
