// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! `GET /admin/clients/{client_id}/keys`: an asymmetric client's public keys.
//!
//! An administrator sees which keys the token endpoint verifies the
//! client's assertions against (`docs/architecture.md` §13.8).
//!
//! The set is read when the request is answered, through the cache the
//! token endpoint reads it through: by value from the registration, or from
//! the registered `jwks_uri` while the client's `Cache-Control` allows. A
//! set that cannot be read is answered as a refusal that says why, never as
//! an empty set. No record of past reads is kept. No specification governs
//! the endpoint: our own design.

#![expect(
    clippy::disallowed_types,
    reason = "the admin API reads and writes JSON documents whose members take any JSON type"
)]

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};

use super::{AdminError, no_store};
use crate::client_keys::KeysError;
use crate::clients::ClientKeys;
use crate::server::AppState;

/// The route.
pub const KEY_SET_ROUTE: &str = "/admin/clients/{client_id}/keys";

/// The members of a JWK the answer carries: its id, its type, its
/// algorithm and its use (RFC 7517 §4.1, §4.2, §4.4 and §4.5).
const MEMBERS: [&str; 4] = ["kid", "kty", "alg", "use"];

/// `GET /admin/clients/{client_id}/keys`: each key of the client's set, in
/// the set's order.
pub(super) async fn key_set(
    State(state): State<Arc<AppState>>,
    Path(client_id): Path<String>,
) -> Result<Response, AdminError> {
    let Some(registered) = state.store().registered_client(&client_id).await? else {
        return Err(AdminError::NotFound(client_id));
    };
    let client = &registered.client;
    let set = state.client_keys().get(client, false).await?;
    let keys = listed(&set)?;
    let body = match &client.keys {
        Some(ClientKeys::Uri(url)) => json!({
            "client_id": client.client_id,
            "source": "jwks_uri",
            "jwks_uri": url.as_str(),
            "keys": keys,
        }),
        Some(ClientKeys::Set(_)) | None => {
            json!({ "client_id": client.client_id, "source": "jwks", "keys": keys })
        }
    };
    Ok(no_store(Json(body).into_response()))
}

/// Returns the `kid`, `kty`, `alg` and `use` of each key of `set`, refusing
/// a set with no `keys` array or a key that is no object with a `kty`
/// (RFC 7517 §5 and §4.1).
fn listed(set: &Value) -> Result<Vec<Value>, KeysError> {
    let keys = set
        .get("keys")
        .and_then(Value::as_array)
        .ok_or(KeysError::NotASet)?;
    keys.iter()
        .map(|key| {
            let key = key.as_object().ok_or(KeysError::NotASet)?;
            if !key.get("kty").is_some_and(Value::is_string) {
                return Err(KeysError::NotASet);
            }
            let members: Map<String, Value> = MEMBERS
                .iter()
                .filter_map(|name| {
                    // NOTE: RFC 7517 §4, kid, alg and use are optional; one that is absent or
                    // no string is left out of the answer.
                    let value = key.get(*name).filter(|value| value.is_string())?;
                    Some(((*name).to_owned(), value.clone()))
                })
                .collect();
            Ok(Value::Object(members))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_key_answers_its_id_type_algorithm_and_use_alone() {
        let set = json!({"keys": [
            {"kty": "EC", "kid": "one", "alg": "ES384", "use": "sig", "crv": "P-384", "x": "a", "y": "b"},
            {"kty": "RSA", "n": "c", "e": "AQAB", "kid": 7},
        ]});
        assert_eq!(
            vec![
                json!({"kty": "EC", "kid": "one", "alg": "ES384", "use": "sig"}),
                json!({"kty": "RSA"}),
            ],
            listed(&set).expect("a set")
        );
    }

    #[test]
    fn a_document_with_no_keys_array_is_no_set() {
        for set in [json!({}), json!({"keys": {}}), json!([])] {
            assert!(matches!(listed(&set), Err(KeysError::NotASet)), "{set}");
        }
    }

    #[test]
    fn a_key_with_no_type_is_no_set() {
        for key in [json!("EC"), json!({"kid": "one"}), json!({"kty": 1})] {
            let set = json!({ "keys": [key] });
            assert!(matches!(listed(&set), Err(KeysError::NotASet)), "{set}");
        }
    }

    #[test]
    fn an_empty_set_lists_no_key() {
        assert_eq!(
            Vec::<Value>::new(),
            listed(&json!({"keys": []})).expect("a set")
        );
    }
}
