// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! How long a fetched key set is held: the freshness the issuer's response
//! gives (RFC 9111 §4.2), kept between `jwks_refresh_interval` and
//! `jwks_max_age`, and an unknown `kid` reading the set again (OpenID
//! Connect Core 1.0 §10.1.1).

use std::error::Error as StdError;
use std::time::Duration;

use ferrohealth_smart::jws::algorithm::Algorithm;
use ferrohealth_smart::resource::Rejection;

use crate::support::Issuer;
use crate::support::JWKS_PATH;
use crate::support::SigningKey;
use crate::support::ec_key;
use crate::support::mint;
use crate::support::server;

/// Starts an issuer whose first key set answer holds `old` and
/// `withdrawn` with the header fields `fields`, and whose every later
/// answer holds `old` alone.
async fn rotating(old: &SigningKey, withdrawn: &SigningKey, fields: &[(&str, &str)]) -> Issuer {
    let issuer = Issuer::bare().await;
    issuer
        .mount_metadata("/.well-known/oauth-authorization-server")
        .await;
    issuer
        .mount_keys_with(&[old, withdrawn], Some(1), fields)
        .await;
    issuer.mount_keys(&[old], None).await;
    issuer
}

/// Returns whether a token `withdrawn` signs still verifies at a resource
/// server for `issuer` with `max_age` and `interval`, and how many times
/// the key set was read.
async fn withdrawn_verifies(
    issuer: &Issuer,
    withdrawn: &SigningKey,
    max_age: Duration,
    interval: Duration,
) -> (bool, usize) {
    let mut settings = issuer.settings();
    settings.jwks_max_age = max_age;
    settings.jwks_refresh_interval = interval;
    let server = server(settings).await;
    let token = mint(withdrawn, &issuer.claims("system/Condition.r"));
    let outcome = server.authenticate(&token).await;
    assert!(
        !matches!(outcome, Err(Rejection::Unavailable { .. })),
        "{outcome:?}"
    );
    (outcome.is_ok(), issuer.reads(JWKS_PATH).await)
}

const HOUR: Duration = Duration::from_secs(3600);

#[tokio::test]
async fn a_set_the_issuer_gives_no_freshness_is_read_again_on_its_next_use()
-> Result<(), Box<dyn StdError>> {
    // NOTE: RFC 9111 §5.2.2.1 (max-age=0), §5.2.2.4 (no-cache) and
    // §5.2.2.5 (no-store), and §5.3 (an invalid Expires has expired).
    let fields: [&[(&str, &str)]; 4] = [
        &[("cache-control", "max-age=0")],
        &[("cache-control", "no-cache")],
        &[("cache-control", "no-store")],
        &[("expires", "0")],
    ];
    for fields in fields {
        let old = ec_key("old", Algorithm::Es256);
        let withdrawn = ec_key("withdrawn", Algorithm::Es256);
        let issuer = rotating(&old, &withdrawn, fields).await;
        let (verifies, reads) = withdrawn_verifies(&issuer, &withdrawn, HOUR, Duration::ZERO).await;
        assert!(!verifies, "{fields:?}: the withdrawn key stops verifying");
        assert_eq!(
            3, reads,
            "{fields:?}: the boot read, the stale set's read, and the unknown kid's"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_set_the_issuer_keeps_fresh_is_not_read_again() -> Result<(), Box<dyn StdError>> {
    // NOTE: RFC 9111 §4.2.1, max-age, else Expires minus Date.
    let format = "%a, %d %b %Y %H:%M:%S GMT";
    let now = jiff::Timestamp::now();
    let date = now.strftime(format).to_string();
    let expires = (now + jiff::SignedDuration::from_mins(30))
        .strftime(format)
        .to_string();
    let fields: [&[(&str, &str)]; 2] = [
        &[("cache-control", "public, max-age=1800")],
        &[("date", &date), ("expires", &expires)],
    ];
    for fields in fields {
        let old = ec_key("old", Algorithm::Es256);
        let withdrawn = ec_key("withdrawn", Algorithm::Es256);
        let issuer = rotating(&old, &withdrawn, fields).await;
        let (verifies, reads) = withdrawn_verifies(&issuer, &withdrawn, HOUR, Duration::ZERO).await;
        assert!(verifies, "{fields:?}: the held set is fresh");
        assert_eq!(1, reads, "{fields:?}: only the boot read");
    }
    Ok(())
}

#[tokio::test]
async fn the_issuers_freshness_is_held_between_the_interval_and_the_max_age()
-> Result<(), Box<dyn StdError>> {
    let old = ec_key("old", Algorithm::Es256);
    let withdrawn = ec_key("withdrawn", Algorithm::Es256);
    // A freshness longer than jwks_max_age is cut to it.
    let issuer = rotating(&old, &withdrawn, &[("cache-control", "max-age=31536000")]).await;
    let (verifies, reads) =
        withdrawn_verifies(&issuer, &withdrawn, Duration::ZERO, Duration::ZERO).await;
    assert!(!verifies, "the max age bounds the issuer's year");
    assert_eq!(
        3, reads,
        "the boot read, the max-age read, and the unknown kid's"
    );
    // A freshness shorter than jwks_refresh_interval is raised to it.
    let issuer = rotating(&old, &withdrawn, &[("cache-control", "no-cache")]).await;
    let (verifies, reads) = withdrawn_verifies(&issuer, &withdrawn, HOUR, HOUR).await;
    assert!(verifies, "the interval bounds how often the set is read");
    assert_eq!(1, reads, "only the boot read");
    Ok(())
}

#[tokio::test]
async fn an_unknown_kid_reads_a_fresh_set_again() -> Result<(), Box<dyn StdError>> {
    // NOTE: OpenID Connect Core 1.0 §10.1.1, the verifier re-retrieves the keys
    // "when it sees an unfamiliar kid value", fresh or not.
    let old = ec_key("old", Algorithm::Es256);
    let rotated = ec_key("rotated", Algorithm::Es256);
    let issuer = Issuer::bare().await;
    issuer
        .mount_metadata("/.well-known/oauth-authorization-server")
        .await;
    issuer
        .mount_keys_with(&[&old], Some(1), &[("cache-control", "max-age=1800")])
        .await;
    issuer.mount_keys(&[&old, &rotated], None).await;
    let mut settings = issuer.settings();
    settings.jwks_max_age = HOUR;
    let server = server(settings).await;
    let token = mint(&rotated, &issuer.claims("system/Condition.r"));
    assert!(server.authenticate(&token).await.is_ok());
    assert_eq!(
        2,
        issuer.reads(JWKS_PATH).await,
        "the boot read and one more"
    );
    Ok(())
}
