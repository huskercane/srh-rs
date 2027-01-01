//! Provider policies applied only after signature, issuer and time verification.
use super::identity::{AuthError, Identity};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

type Object = Map<String, Value>;

/// Signature-covered fields exposed to authorization after verification.
pub struct VerifiedJoseHeader<'a> {
    pub typ: Option<&'a str>,
}

/// Each provider must enforce audience and access-token separation.
pub trait TokenProfile: Send + Sync {
    fn authorize(&self, header: &VerifiedJoseHeader<'_>, claims: Value)
    -> Result<Grant, AuthError>;
    fn supports_introspection(&self) -> bool;
}

/// Grant may only carry data that narrows privilege. Script and command allowlists
/// belong to server policy. Explain any new field in the PR.
pub struct Grant {
    pub subject: String,
    pub roles: Vec<String>,
    pub pool: Option<String>,
    pub blocked_commands: Vec<String>,
    pub key_prefix: Option<String>,
}

pub struct Keycloak {
    pub audience: String,
    pub client_id: String,
}

pub struct Okta {
    pub audience: String,
    pub client_id: String,
    pub roles_claim: String,
}

fn audience(value: Option<&Value>, expected: &str) -> Result<bool, AuthError> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::String(s)) => Ok(s == expected),
        Some(Value::Array(values)) if values.iter().all(Value::is_string) => {
            Ok(values.iter().any(|v| v == expected))
        }
        _ => Err(AuthError::Rejected),
    }
}

fn strings(value: Option<Value>) -> Result<Vec<String>, AuthError> {
    match value {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .into_iter()
            .map(|v| match v {
                Value::String(s) => Ok(s),
                _ => Err(AuthError::Rejected),
            })
            .collect(),
        _ => Err(AuthError::Rejected),
    }
}

fn optional_string(value: Option<Value>) -> Result<Option<String>, AuthError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        _ => Err(AuthError::Rejected),
    }
}

fn grant(mut claims: Object, roles: Vec<String>) -> Result<Grant, AuthError> {
    Ok(Grant {
        subject: optional_string(claims.remove("sub"))?.ok_or(AuthError::Rejected)?,
        roles,
        pool: optional_string(claims.remove("srh_pool"))?,
        blocked_commands: strings(claims.remove("srh_blocked_commands"))?,
        key_prefix: optional_string(claims.remove("srh_key_prefix"))?,
    })
}

impl TokenProfile for Keycloak {
    fn supports_introspection(&self) -> bool {
        true
    }

    fn authorize(&self, _: &VerifiedJoseHeader<'_>, claims: Value) -> Result<Grant, AuthError> {
        let Value::Object(mut claims) = claims else {
            return Err(AuthError::Rejected);
        };
        let azp = optional_string(claims.remove("azp"))?;
        if claims.get("typ").and_then(Value::as_str) != Some("Bearer")
            || (!audience(claims.get("aud"), &self.audience)?
                && azp.as_deref() != Some(&self.audience))
        {
            return Err(AuthError::Rejected);
        }
        let mut roles = Vec::new();
        if let Some(access) = claims.remove("resource_access") {
            let Value::Object(clients) = access else {
                return Err(AuthError::Rejected);
            };
            // Preserve typed decoding's rejection of malformed entries for other clients.
            for (client, entry) in clients {
                let Value::Object(mut entry) = entry else {
                    return Err(AuthError::Rejected);
                };
                let candidate = strings(entry.remove("roles"))?;
                if client == self.client_id {
                    roles = candidate;
                }
            }
        }
        grant(claims, roles)
    }
}

impl TokenProfile for Okta {
    fn supports_introspection(&self) -> bool {
        true
    }

    fn authorize(&self, _: &VerifiedJoseHeader<'_>, claims: Value) -> Result<Grant, AuthError> {
        let Value::Object(mut claims) = claims else {
            return Err(AuthError::Rejected);
        };
        if !audience(claims.get("aud"), &self.audience)?
            || claims.get("cid").and_then(Value::as_str) != Some(&self.client_id)
            || !claims
                .get("scp")
                .is_some_and(|v| matches!(v,Value::Array(a) if a.iter().all(Value::is_string)))
            || claims.contains_key("nonce")
        {
            return Err(AuthError::Rejected);
        }
        let roles = strings(claims.remove(&self.roles_claim))?;
        grant(claims, roles)
    }
}

/// Applies server policy once for every provider. The full subject identifies
/// the rate-limit bucket while a deployment accepts exactly one issuer.
pub fn identity(
    grant: Grant,
    role_prefix: &str,
    pools: &HashMap<String, HashSet<String>>,
) -> Result<Identity, AuthError> {
    let roles = &grant.roles;
    let role = |name: &str| {
        let expected = format!("{}{name}", role_prefix);
        roles.iter().any(|candidate| candidate == &expected)
    };
    let (read_only, is_admin) = if role("admin") {
        (false, true)
    } else if role("write") {
        (false, false)
    } else if role("read") {
        (true, false)
    } else {
        return Err(AuthError::Forbidden("NOPERM no redis role".to_owned()));
    };
    let pool = grant.pool.unwrap_or_else(|| "default".to_owned());
    let Some(allowed_script_sha256) = pools.get(&pool) else {
        return Err(AuthError::Forbidden("NOPERM invalid redis pool".to_owned()));
    };
    Ok(Identity {
        subject: grant.subject.clone(),
        bucket_key: grant.subject,
        pool,
        read_only,
        is_admin,
        legacy: false,
        allowed_commands: None,
        blocked_commands: grant
            .blocked_commands
            .into_iter()
            .map(|command| command.to_ascii_uppercase())
            .collect(),
        allowed_script_sha256: allowed_script_sha256.clone(),
        key_prefix: grant.key_prefix,
    })
}
