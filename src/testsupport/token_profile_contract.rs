//! Shared authorization checks for every provider.
use crate::domain::identity::AuthError;
use crate::domain::token_profile::{Grant, TokenProfile, VerifiedJoseHeader, identity};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

fn contract(profile: &dyn TokenProfile, valid: Value, id: Value, no_role: Value) {
    let pools = HashMap::from([("default".to_owned(), HashSet::from(["server".to_owned()]))]);
    let authorize = |value| {
        let grant = profile.authorize(&VerifiedJoseHeader { typ: Some("JWT") }, value)?;
        identity(grant, "redis:", &pools)
    };
    assert!(profile.supports_introspection());
    let mut wrong = valid.clone();
    wrong["aud"] = json!(["wrong"]);
    assert_eq!(authorize(wrong), Err(AuthError::Rejected));
    assert_eq!(authorize(id), Err(AuthError::Rejected));
    assert_eq!(
        authorize(no_role),
        Err(AuthError::Forbidden("NOPERM no redis role".into()))
    );
    let mut widened = valid;
    for name in [
        "allowed_commands",
        "allowed_script_sha256",
        "srh_allowed_commands",
        "srh_allowed_script_sha256",
    ] {
        widened[name] = json!(["injected"]);
    }
    let result = authorize(widened.clone()).unwrap();
    assert_eq!(result.allowed_script_sha256, pools["default"]);
    assert!(
        result.allowed_commands.is_none() && !result.legacy && result.read_only && !result.is_admin
    );
    widened["srh_pool"] = json!("missing");
    assert_eq!(
        authorize(widened),
        Err(AuthError::Forbidden("NOPERM invalid redis pool".into()))
    );
}

#[test]
fn keycloak_contract() {
    use crate::domain::token_profile::Keycloak;
    let profile = Keycloak {
        audience: "api".into(),
        client_id: "app".into(),
    };
    let valid = json!({"sub":"user","aud":"api","typ":"Bearer","resource_access":{"app":{"roles":["redis:read"]}}});
    let mut id = valid.clone();
    id["typ"] = json!("ID");
    let mut missing = valid.clone();
    missing.as_object_mut().unwrap().remove("typ");
    assert!(matches!(
        profile.authorize(&VerifiedJoseHeader { typ: None }, missing),
        Err(AuthError::Rejected)
    ));
    let mut empty = valid.clone();
    empty["resource_access"] = json!({});
    contract(&profile, valid, id, empty);
}

#[test]
fn okta_contract() {
    use crate::domain::token_profile::Okta;
    let profile = Okta {
        audience: "api".into(),
        client_id: "app".into(),
        roles_claim: "srh_roles".into(),
    };
    let valid =
        json!({"sub":"user","aud":["api"],"cid":"app","scp":["openid"],"srh_roles":["redis:read"]});
    let mut id = valid.clone();
    id["aud"] = json!("app");
    id["azp"] = json!("api");
    let mut empty = valid.clone();
    empty["srh_roles"] = json!(["unrelated"]);
    contract(&profile, valid, id, empty);
}

/// Exhaustive by design. Adding any privilege-bearing field must force review.
#[test]
fn grant_shape_is_exhaustive() {
    let grant = Grant {
        subject: "full-subject".into(),
        roles: vec![
            "redis:read".into(),
            "redis:write".into(),
            "redis:admin".into(),
        ],
        pool: Some("tenant".into()),
        blocked_commands: vec!["set".into()],
        key_prefix: Some("tenant:".into()),
    };
    let Grant {
        ref subject,
        ref roles,
        ref pool,
        ref blocked_commands,
        ref key_prefix,
    } = grant;
    let pools = HashMap::from([(pool.clone().unwrap(), HashSet::new())]);
    let expected = (
        subject.clone(),
        roles.len(),
        blocked_commands[0].to_uppercase(),
        key_prefix.clone(),
    );
    let result = identity(grant, "redis:", &pools).unwrap();
    assert_eq!(result.subject, expected.0);
    assert_eq!(result.bucket_key, result.subject);
    assert_eq!(result.pool, "tenant");
    assert_eq!(expected.1, 3);
    assert!(result.is_admin && !result.read_only);
    assert!(result.blocked_commands.contains(&expected.2));
    assert_eq!(result.key_prefix, expected.3);
}
