// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The failure of a lookup, held without the address the lookup was sent to.

/// Why a request failed, without its address.
///
/// `reqwest` writes the address into its error's text. This type is built
/// from such an error by [`From`] alone, which takes the address out, so no
/// error that holds it reaches a log line.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct Unaddressed(reqwest::Error);

impl From<reqwest::Error> for Unaddressed {
    fn from(error: reqwest::Error) -> Self {
        Self(error.without_url())
    }
}

#[cfg(test)]
mod tests {
    use ferrohealth_server::run::chain;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::super::PickerError;
    use super::super::send::read;

    /// The subject id every lookup of these cases asks for.
    const SUBJECT: &str = "ins01";
    /// A body that ends before its length.
    const PART: &str = "HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{";
    /// An answer that sends the lookup to its own address again.
    const AGAIN: &str = "HTTP/1.1 307 Temporary Redirect\r\nlocation: /ehr?subject_id=ins01\r\n\
                         content-length: 0\r\nconnection: close\r\n\r\n";
    /// A body that is no JSON.
    const TEXT: &str = "HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\nno JSON";

    /// Returns the lookup of [`SUBJECT`] at a server that writes `answer` to
    /// every request and then closes, or `holds` the connection open.
    async fn answered(answer: &'static str, holds: bool) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bound");
        let at = listener.local_addr().expect("an address");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0_u8; 4096];
                let _read = stream.read(&mut request).await.expect("the request");
                stream
                    .write_all(answer.as_bytes())
                    .await
                    .expect("the answer");
                if holds {
                    std::future::pending::<()>().await;
                }
            }
        });
        format!("http://{at}/ehr?subject_id={SUBJECT}")
    }

    /// Returns the lookup of [`SUBJECT`] at a port nothing listens on.
    async fn unreachable() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bound");
        let at = listener.local_addr().expect("an address");
        drop(listener);
        format!("http://{at}/ehr?subject_id={SUBJECT}")
    }

    /// Asserts that the lookup at `url` fails as `way` tells, and that its
    /// error and causes hold no address.
    async fn held_without_address(url: &str, way: fn(&reqwest::Error) -> bool, waits: bool) {
        let client = reqwest::Client::new();
        // A server that never answers is given up at once, any other has time.
        let limit = std::time::Duration::from_millis(if waits { 50 } else { 30_000 });
        let failed = read(client.get(url).timeout(limit))
            .await
            .expect_err("the lookup fails");
        let PickerError::Fetch(kept) = &failed else {
            panic!("another failure: {}", chain(&failed));
        };
        assert!(way(&kept.0), "failed in another way: {}", chain(&failed));
        let written = format!("{} {failed:?}", chain(&failed));
        assert!(!written.contains(SUBJECT), "the address: {written}");
        assert!(!written.contains("/ehr"), "the address: {written}");
    }

    #[tokio::test]
    async fn a_lookup_at_an_unreachable_server_is_held_without_its_address() {
        let url = unreachable().await;
        held_without_address(&url, reqwest::Error::is_connect, false).await;
    }

    #[tokio::test]
    async fn a_lookup_that_gets_no_answer_in_time_is_held_without_its_address() {
        let url = answered("", true).await;
        held_without_address(&url, reqwest::Error::is_timeout, true).await;
    }

    #[tokio::test]
    async fn a_lookup_whose_answer_stops_halfway_is_held_without_its_address() {
        let url = answered(PART, true).await;
        held_without_address(&url, reqwest::Error::is_timeout, true).await;
    }

    #[tokio::test]
    async fn a_lookup_whose_answer_breaks_off_is_held_without_its_address() {
        let url = answered(PART, false).await;
        held_without_address(&url, reqwest::Error::is_decode, false).await;
    }

    #[tokio::test]
    async fn a_lookup_sent_round_in_redirects_is_held_without_its_address() {
        let url = answered(AGAIN, false).await;
        held_without_address(&url, reqwest::Error::is_redirect, false).await;
    }

    #[tokio::test]
    async fn a_lookup_answered_with_no_json_is_held_without_its_address() {
        let url = answered(TEXT, false).await;
        held_without_address(&url, reqwest::Error::is_decode, false).await;
    }
}
