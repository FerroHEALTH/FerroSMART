// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The upgrade of a database FerroSMART 0.25.0 left (`docs/architecture.md`
//! §13.9), against a real PostgreSQL: what stays, what ends, and which
//! database is refused.

#![expect(
    clippy::disallowed_types,
    reason = "the test's fixtures and wire assertions are JSON"
)]

use ferrosmart::audit::{Event, Happening, happened};
use ferrosmart::store::Store;
use ferrosmart::store::grant::Access;
use http::{StatusCode, header};
use serde_json::{Value, json};
use sqlx::Connection as _;
use sqlx::migrate::{MigrateError, Migrator};

use crate::introspection::{GATEWAY_SECRET, ISSUER, Server, VAULT_SECRET, inactive};
use crate::support::{Database, LAST_OF_0_25_0, RESOURCE, all_records, commit};

/// The tables whose rows an upgrade keeps, the audit records beside them.
const KEPT: [&str; 9] = [
    "client",
    "signing_key",
    "upstream_session",
    "pending_logout",
    "seen_saml_assertion",
    "seen_jti",
    "consent",
    "recent_patient",
    "brand_bundle",
];

/// Connects to the database of `server`.
async fn connected(server: &Server) -> sqlx::PgConnection {
    sqlx::PgConnection::connect(&server.database_url())
        .await
        .expect("connects")
}

/// Returns every row of `table`, in one order.
async fn rows(connection: &mut sqlx::PgConnection, table: &str) -> Vec<Value> {
    // The name is one of this file's own, never input.
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT to_jsonb(t) FROM {table} t ORDER BY to_jsonb(t)::text"
    )))
    .fetch_all(connection)
    .await
    .expect("the rows read")
}

/// Returns the migrations this release carries up to the one numbered
/// `last`, taking no lock, which a refused run would keep.
fn migrations(last: i64) -> Migrator {
    let carried = sqlx::migrate!("./migrations");
    let kept = carried
        .iter()
        .filter(|migration| migration.version <= last)
        .cloned()
        .collect();
    let mut migrator = Migrator::with_migrations(kept);
    migrator.set_locking(false);
    migrator
}

/// Starts a server on a database of 0.25.0 with one lasting grant of the
/// public app, and returns it with the grant's refresh and access token.
async fn with_lasting_access() -> (Box<Server>, String, String) {
    let server = Box::new(Box::pin(Server::start()).await);
    let grant = server
        .grant(
            "app",
            Some(Access::Offline),
            None,
            &json!({"patient": "123"}),
        )
        .await;
    let refresh = server.refresh(&grant, 3600).await;
    let access = server.access("app", Some(&grant), 300).await;
    (server.before_the_upgrade().await, refresh, access)
}

#[tokio::test]
async fn clients_consents_keys_and_records_stay_as_they_were() {
    let server = Box::new(Server::start().await);
    server.refresh_keys().await;
    let introspecting = server.token("rs", "system/introspect", ISSUER).await;
    assert!(!introspecting.is_empty(), "an assertion is used");
    let mut tx = server.store.begin().await.expect("begins");
    tx.remember("alice", "app", RESOURCE, "openid patient/Observation.rs")
        .await
        .expect("remembered");
    tx.disable_client("portal").await.expect("disabled");
    commit(tx).await;
    server
        .store
        .remember_patient("alice", RESOURCE, "123")
        .await
        .expect("remembered");
    let server = server.before_the_upgrade().await;
    let mut connection = connected(&server).await;
    let mut before = Vec::new();
    for table in KEPT {
        before.push((table, rows(&mut connection, table).await));
    }
    let logged = all_records(&server.store).await;

    server.store.migrate().await.expect("the upgrade runs");

    for (table, held) in before {
        assert_eq!(held, rows(&mut connection, table).await, "{table}");
        if [
            "client",
            "signing_key",
            "seen_jti",
            "consent",
            "recent_patient",
        ]
        .contains(&table)
        {
            assert!(!held.is_empty(), "the case fills {table}");
        }
    }
    let after = all_records(&server.store).await;
    assert_eq!(
        Some(logged.as_slice()),
        after.get(..logged.len()),
        "the records and their order"
    );
    drop(connection);
    server.stop().await;
}

#[tokio::test]
async fn every_client_authenticates_with_what_it_had() {
    use base64::Engine as _;
    let (server, refresh, _) = with_lasting_access().await;
    server.store.migrate().await.expect("the upgrade runs");
    // A secret, a key, and a public client: each is known, whatever it asks for.
    let basic = |client: &str, secret: &str| {
        let secret: String = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
        let pair = format!("{client}:{secret}");
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(pair)
        )
    };
    let form = [(String::from("token"), refresh.clone())];
    let (status, _, body) = server
        .post_authorized("/introspect", &form, Some(basic("gateway", GATEWAY_SECRET)))
        .await;
    assert_eq!(StatusCode::OK, status, "a client with a secret: {body}");
    let (status, headers, body) = server
        .post_authorized("/introspect", &form, Some(basic("gateway", VAULT_SECRET)))
        .await;
    assert_eq!(StatusCode::UNAUTHORIZED, status, "another secret: {body}");
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));
    let token = server.token("export", "system/Patient.rs", RESOURCE).await;
    assert_eq!(
        Some(&json!(true)),
        server.introspect(&token).await.get("active"),
        "a client with a key"
    );
    server.stop().await;
}

#[tokio::test]
async fn running_access_ends() {
    let (server, refresh, access) = with_lasting_access().await;
    server.store.migrate().await.expect("the upgrade runs");
    let form = [
        (String::from("grant_type"), String::from("refresh_token")),
        (String::from("refresh_token"), refresh.clone()),
        (String::from("client_id"), String::from("app")),
    ];
    let (status, _, body) = server.post("/token", &form, None).await;
    assert_eq!(StatusCode::BAD_REQUEST, status, "{body}");
    assert_eq!(Some(&json!("invalid_grant")), body.get("error"), "{body}");
    assert_eq!(inactive(), server.introspect(&refresh).await);
    assert_eq!(inactive(), server.introspect(&access).await);
    server.stop().await;
}

#[tokio::test]
async fn the_token_of_a_system_ends_too() {
    let server = Box::new(Server::start().await);
    let token = server.token("export", "system/Patient.rs", RESOURCE).await;
    let server = server.before_the_upgrade().await;
    server.store.migrate().await.expect("the upgrade runs");
    assert_eq!(inactive(), server.introspect(&token).await);
    server.stop().await;
}

#[tokio::test]
async fn nothing_under_way_is_carried_over() {
    let server = Box::new(Server::start().await).before_the_upgrade().await;
    let mut connection = connected(&server).await;
    sqlx::raw_sql(
        "INSERT INTO authorization_code (code_hash, client_id, redirect_uri, code_challenge, \
           audience, subject, scope, auth_time, expires_at) \
         VALUES ('code', 'app', 'https://app.example.org/callback', 'challenge', \
           'https://ehr.example.org/fhir', 'alice', 'openid', 0, now() + interval '1 minute');
         INSERT INTO pending_authorization (id, client_id, redirect_uri, scope, state, \
           code_challenge, audience, upstream_state, upstream_nonce, upstream_verifier, \
           form_token, expires_at) \
         VALUES ('pending', 'app', 'https://app.example.org/callback', 'openid', 'state', \
           'challenge', 'https://ehr.example.org/fhir', 'state', 'nonce', 'verifier', 'form', \
           now() + interval '10 minutes');
         INSERT INTO interaction_challenge (challenge_hash, pending_id, kind) \
         VALUES ('challenge', 'pending', 'consent');
         INSERT INTO pushed_request (request_uri_hash, client_id, parameters, expires_at) \
         VALUES ('pushed', 'app', 'scope=openid', now() + interval '1 minute');
         INSERT INTO launch (launch_hash, ehr_client_id, client_id, audience, context, expires_at) \
         VALUES ('launch', 'export', 'app', 'https://ehr.example.org/fhir', '{}', \
           now() + interval '5 minutes');
         INSERT INTO wallet_answer (nonce, pending_id, response_code_hash, identity, expires_at) \
         VALUES ('nonce', 'pending', 'response', '{}', now() + interval '1 minute');",
    )
    .execute(&mut connection)
    .await
    .expect("a login, a code and a launch are under way");

    server.store.migrate().await.expect("the upgrade runs");

    for table in [
        "authorization_code",
        "pending_authorization",
        "interaction_challenge",
        "pushed_request",
        "launch",
        "wallet_answer",
    ] {
        assert!(rows(&mut connection, table).await.is_empty(), "{table}");
    }
    drop(connection);
    server.stop().await;
}

#[tokio::test]
async fn the_access_log_says_once_what_the_upgrade_ended() {
    let (server, _, _) = with_lasting_access().await;
    let before = all_records(&server.store).await;
    server.store.migrate().await.expect("the upgrade runs");
    server.store.migrate().await.expect("and runs once");
    let after = all_records(&server.store).await;
    assert_eq!(before.len() + 1, after.len(), "one record more");
    let record = after.last().expect("the upgrade's record");

    let endpoint = url::Url::parse(ISSUER).expect("a URL");
    let written = server
        .audit()
        .row(
            &happened(&Happening {
                event: Event::GrantRevoked,
                issuer: ISSUER,
                client_id: None,
                subject: None,
                from: std::net::Ipv4Addr::LOCALHOST.into(),
                endpoint: &endpoint,
                details: vec![
                    ("reason", String::from("upgrade to 0.26.0")),
                    ("grants", String::from("1")),
                    ("access_tokens", String::from("1")),
                    ("codes", String::from("0")),
                ],
            }),
            Event::GrantRevoked.code(),
            None,
            None,
        )
        .expect("written");
    let written: Value = serde_json::from_str(&written.document).expect("JSON");
    // NOTE: docs/architecture.md §13.2, the record has the form of every other write; the
    // upgrade itself is its one agent, since no request asked for it.
    for member in [
        "/resourceType",
        "/type",
        "/subtype",
        "/action",
        "/outcome",
        "/source",
        "/entity",
        "/agent/0/type",
    ] {
        assert!(written.pointer(member).is_some(), "{member}: {written}");
        assert_eq!(written.pointer(member), record.pointer(member), "{member}");
    }
    assert_eq!(
        record.pointer("/source/observer"),
        record.pointer("/agent/0/who"),
        "FerroSMART did it"
    );
    let recorded = record
        .get("recorded")
        .and_then(Value::as_str)
        .expect("a time");
    recorded.parse::<jiff::Timestamp>().expect("an instant");
    server.stop().await;
}

#[tokio::test]
async fn an_empty_access_log_gets_the_record_too() {
    let (server, _, _) = with_lasting_access().await;
    let mut connection = connected(&server).await;
    sqlx::query("DELETE FROM audit_record")
        .execute(&mut connection)
        .await
        .expect("no record is left");
    server.store.migrate().await.expect("the upgrade runs");
    let records = all_records(&server.store).await;
    assert_eq!(1, records.len());
    assert_eq!(
        Some(&json!("FerroSMART")),
        records
            .first()
            .and_then(|record| record.pointer("/source/observer/display"))
    );
    drop(connection);
    server.stop().await;
}

/// Returns the columns, constraints and indexes of the database `url`
/// names, in one order, without the name of its schema.
async fn shape(url: &str) -> Vec<String> {
    let mut connection = sqlx::PgConnection::connect(url).await.expect("connects");
    sqlx::query_scalar(
        "SELECT replace(line, current_schema() || '.', '') FROM ( \
           SELECT format('column %s.%s %s: %s %s %s', table_name, ordinal_position, column_name, \
             data_type, is_nullable, column_default) AS line \
           FROM information_schema.columns WHERE table_schema = current_schema() \
           UNION ALL SELECT format('constraint %s %s %s', conrelid::regclass, conname, \
             pg_get_constraintdef(oid)) \
           FROM pg_constraint WHERE connamespace = current_schema()::regnamespace \
           UNION ALL SELECT format('index %s', indexdef) \
           FROM pg_indexes WHERE schemaname = current_schema()) AS shape ORDER BY 1",
    )
    .fetch_all(&mut connection)
    .await
    .expect("the catalog reads")
}

#[tokio::test]
async fn an_upgraded_database_has_the_schema_of_a_new_one() {
    let (server, _, _) = with_lasting_access().await;
    let new = Database::create().await;
    let new_url = secrecy::ExposeSecret::expose_secret(&new.url).to_owned();
    assert_ne!(
        shape(&new_url).await,
        shape(&server.database_url()).await,
        "0.25.0 had another"
    );
    server.store.migrate().await.expect("the upgrade runs");
    let upgraded = shape(&server.database_url()).await;
    assert_eq!(shape(&new_url).await, upgraded);
    for column in [
        "column pending_authorization.34 upstream_login: jsonb YES ",
        "column authorization_code.20 upstream_login: text YES ",
        "column authorization_code.21 upstream_provider: text YES ",
        "column authorization_code.22 own_patient: boolean NO false",
        "column authorization_code.23 grant_id: text YES ",
        "column authorization_grant.18 upstream_login: text YES ",
        "column authorization_grant.19 upstream_provider: text YES ",
        "column authorization_grant.20 own_patient: boolean NO ",
        "column authorization_grant.21 confirmed_at: timestamp with time zone NO now()",
    ] {
        assert!(upgraded.iter().any(|line| line == column), "{column}");
    }
    let store = Store::connect(&new.url, 1).await.expect("connects");
    assert!(
        all_records(&store).await.is_empty(),
        "a new database ended nothing"
    );
    new.drop_schema(store).await;
    server.stop().await;
}

#[tokio::test]
async fn the_upgrade_rewrites_no_table() {
    let (server, _, _) = with_lasting_access().await;
    let mut connection = connected(&server).await;
    let files = "SELECT relname::text, pg_relation_filenode(oid)::bigint FROM pg_class \
         WHERE relnamespace = current_schema()::regnamespace AND relkind = 'r'";
    let before: Vec<(String, i64)> = sqlx::query_as(files)
        .fetch_all(&mut connection)
        .await
        .expect("the catalog reads");
    server.store.migrate().await.expect("the upgrade runs");
    let after: Vec<(String, i64)> = sqlx::query_as(files)
        .fetch_all(&mut connection)
        .await
        .expect("the catalog reads");
    assert!(!before.is_empty(), "the old database has tables");
    // A table the upgrade adds has no file to compare.
    for table in &before {
        assert!(after.contains(table), "{table:?} was rewritten: {after:?}");
    }
    drop(connection);
    server.stop().await;
}

#[tokio::test]
async fn replicas_that_start_together_upgrade_once() {
    let (server, _, _) = with_lasting_access().await;
    let before = all_records(&server.store).await.len();
    let other = server.replica().await;
    let (one, two) = tokio::join!(server.store.migrate(), other.store.migrate());
    one.expect("the first starts");
    two.expect("the second starts");
    assert_eq!(before + 1, all_records(&server.store).await.len());
    drop(other);
    server.stop().await;
}

#[tokio::test]
async fn release_0_25_0_does_not_start_on_an_upgraded_database() {
    let (server, _, _) = with_lasting_access().await;
    server.store.migrate().await.expect("the upgrade runs");
    let mut connection = connected(&server).await;
    let refused = migrations(LAST_OF_0_25_0)
        .run(&mut connection)
        .await
        .expect_err("refused");
    assert!(
        matches!(refused, MigrateError::VersionMissing(9)),
        "{refused}"
    );
    drop(connection);
    server.stop().await;
}

#[tokio::test]
async fn a_replica_of_0_25_0_that_still_runs_opens_no_access() {
    let (server, _, _) = with_lasting_access().await;
    server.store.migrate().await.expect("the upgrade runs");
    let mut connection = connected(&server).await;
    let held = rows(&mut connection, "authorization_grant").await;
    // The columns 0.25.0 names when a code opens a grant.
    let refused = sqlx::query(
        "INSERT INTO authorization_grant (id, client_id, subject, fhir_user, audience, scope, \
         context, auth_time, access, upstream_session, roles, basis, acr, dpop_jkt, person_claims) \
         VALUES ('late', 'app', 'alice', 'Patient/123', $1, 'patient/Observation.rs offline_access', \
         '{}', 0, 'offline', NULL, '{}', 'page', NULL, NULL, NULL)",
    )
    .bind(RESOURCE)
    .execute(&mut connection)
    .await
    .expect_err("refused");
    let refused = refused.as_database_error().expect("the database refuses");
    assert_eq!(
        sqlx::error::ErrorKind::NotNullViolation,
        refused.kind(),
        "{refused}"
    );
    assert!(refused.message().contains("own_patient"), "{refused}");
    assert_eq!(held, rows(&mut connection, "authorization_grant").await);
    drop(connection);
    server.stop().await;
}

#[tokio::test]
async fn a_database_of_other_files_is_refused_and_left_as_it_was() {
    let (server, refresh, _) = with_lasting_access().await;
    let mut connection = connected(&server).await;
    sqlx::query("UPDATE _sqlx_migrations SET checksum = '\\x00' WHERE version = 5")
        .execute(&mut connection)
        .await
        .expect("an older release applied another file");
    let shaped = shape(&server.database_url()).await;
    let held = rows(&mut connection, "refresh_token").await;
    assert_eq!(1, held.len(), "{refresh} is live");
    let refused = migrations(i64::MAX)
        .run(&mut connection)
        .await
        .expect_err("refused");
    assert!(
        matches!(refused, MigrateError::VersionMismatch(5)),
        "{refused}"
    );
    assert_eq!(shaped, shape(&server.database_url()).await);
    assert_eq!(held, rows(&mut connection, "refresh_token").await);
    drop(connection);
    server.stop().await;
}

#[tokio::test]
async fn an_upgrade_that_fails_halfway_changes_nothing() {
    let (server, _, _) = with_lasting_access().await;
    let mut connection = connected(&server).await;
    // The last statement of the step meets a column it is to add.
    sqlx::query("ALTER TABLE authorization_grant ADD COLUMN confirmed_at timestamptz")
        .execute(&mut connection)
        .await
        .expect("altered");
    let shaped = shape(&server.database_url()).await;
    let mut before = Vec::new();
    for table in ["authorization_grant", "refresh_token", "audit_record"] {
        before.push((table, rows(&mut connection, table).await));
    }
    migrations(i64::MAX)
        .run(&mut connection)
        .await
        .expect_err("the step fails");
    assert_eq!(shaped, shape(&server.database_url()).await);
    for (table, held) in before {
        assert_eq!(held, rows(&mut connection, table).await, "{table}");
    }
    sqlx::query("ALTER TABLE authorization_grant DROP COLUMN confirmed_at")
        .execute(&mut connection)
        .await
        .expect("altered");
    migrations(i64::MAX)
        .run(&mut connection)
        .await
        .expect("the next start upgrades");
    drop(connection);
    server.stop().await;
}
