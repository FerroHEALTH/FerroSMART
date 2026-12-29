// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The read of an authorization server while a product starts.
//!
//! On a host where everything starts at once, the authorization server is
//! often a moment later than the product. A read that finds it not up yet is
//! made again for a bounded time; a wrong answer ends the start at once. No
//! specification governs this: our own design.

use std::error::Error;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::time::Duration;

use tokio::sync::OnceCell;
use tokio::time::Instant;

use crate::resource::Rejection;
use crate::resource::ResourceError;

/// The first wait after a read that found the authorization server not up.
const FIRST_WAIT: Duration = Duration::from_secs(1);

/// The longest wait between two reads.
const LONGEST_WAIT: Duration = Duration::from_mins(1);

/// An authorization server a product could not read while it started.
#[derive(Debug, Clone, thiserror::Error)]
#[error("the authorization server {issuer} could not be read")]
pub struct StartError {
    /// The issuer identifier.
    pub issuer: String,
    /// Why the last read failed.
    #[source]
    pub source: Arc<ResourceError>,
}

/// What is read of an authorization server once: while the product starts,
/// or for the first token that needs it.
#[derive(Debug)]
pub(super) struct FirstRead<T> {
    /// What was read, once a read succeeded.
    value: OnceCell<Arc<T>>,
    /// When the last read failed and why, so tokens do not repeat it.
    failed: Mutex<Option<(Instant, Arc<ResourceError>)>>,
}

impl<T> Default for FirstRead<T> {
    fn default() -> Self {
        Self {
            value: OnceCell::new(),
            failed: Mutex::new(None),
        }
    }
}

impl<T> FirstRead<T> {
    /// Returns what was read, when a read has succeeded.
    pub(super) fn get(&self) -> Option<&Arc<T>> {
        self.value.get()
    }

    /// Returns what was read, making `read` for a token when none has
    /// succeeded yet and none failed within `interval`; concurrent tokens
    /// share one read.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::Unread`] with the failure.
    pub(super) async fn for_token<F>(
        &self,
        issuer: &str,
        interval: Duration,
        read: impl Fn() -> F,
    ) -> Result<&Arc<T>, Rejection>
    where
        F: Future<Output = Result<T, ResourceError>>,
    {
        if let Some(value) = self.value.get() {
            return Ok(value);
        }
        let recent = self
            .failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|(at, _)| at.elapsed() < interval)
            .map(|(_, source)| Arc::clone(source));
        if let Some(source) = recent {
            return Err(Rejection::Unread { source });
        }
        self.read(&read).await.map_err(|source| {
            tracing::warn!(
                %issuer,
                error = %source,
                "the issuer could not be read; its tokens answer 503"
            );
            Rejection::Unread { source }
        })
    }

    /// Makes `read` while the product starts, again for at most `patience`
    /// while the authorization server is not up.
    ///
    /// # Errors
    ///
    /// Returns the [`StartError`] of a failure that waiting does not mend at
    /// once, and of the last one once `patience` is over.
    pub(super) async fn at_start<F>(
        &self,
        issuer: &str,
        patience: Duration,
        read: impl Fn() -> F,
    ) -> Result<(), StartError>
    where
        F: Future<Output = Result<T, ResourceError>>,
    {
        until_up(
            issuer,
            patience,
            |error: &Arc<ResourceError>| error.is_not_up(),
            || self.read(&read),
        )
        .await
        .map(|_value| ())
        .map_err(|source| StartError {
            issuer: issuer.to_owned(),
            source,
        })
    }

    /// Makes `read` when none has succeeded yet, and keeps its outcome.
    async fn read<F>(&self, read: &impl Fn() -> F) -> Result<&Arc<T>, Arc<ResourceError>>
    where
        F: Future<Output = Result<T, ResourceError>>,
    {
        self.value
            .get_or_try_init(|| async { read().await.map(Arc::new) })
            .await
            .map_err(|source| {
                let source = Arc::new(source);
                *self.failed.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some((Instant::now(), Arc::clone(&source)));
                source
            })
    }
}

/// Returns what `read` reads from `issuer`, reading again after a growing
/// wait while `not_up` says the failure is one of a server that is not up,
/// for at most `patience`.
///
/// The first such failure is logged, once.
///
/// # Errors
///
/// Returns the first failure that is another, and the last one once
/// `patience` is over.
async fn until_up<T, E, F>(
    issuer: &str,
    patience: Duration,
    not_up: impl Fn(&E) -> bool,
    mut read: impl FnMut() -> F,
) -> Result<T, E>
where
    E: Error,
    F: Future<Output = Result<T, E>>,
{
    let start = Instant::now();
    let mut wait = FIRST_WAIT;
    let mut told = false;
    loop {
        let error = match read().await {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        let left = patience.saturating_sub(start.elapsed());
        if left.is_zero() || !not_up(&error) {
            return Err(error);
        }
        if !told {
            tracing::warn!(
                %issuer,
                %error,
                patience_seconds = patience.as_secs(),
                "waiting for the authorization server; no token of it is admitted until it answers"
            );
            told = true;
        }
        tokio::time::sleep(wait.min(left)).await;
        wait = wait.saturating_mul(2).min(LONGEST_WAIT);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::time::Duration;

    use tokio::time::Instant;

    use super::until_up;

    /// A failed read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
    enum Failed {
        /// The server is not up.
        #[error("not up")]
        NotUp,
        /// The server gave a wrong answer.
        #[error("wrong")]
        Wrong,
    }

    /// Reads `answers` in turn, the last one again and again, with `patience`,
    /// on tokio's paused clock, and returns the outcome with the second each
    /// read was made at.
    async fn reads(
        patience: Duration,
        answers: &[Result<&'static str, Failed>],
    ) -> (Result<&'static str, Failed>, Vec<u64>) {
        let start = Instant::now();
        let at = RefCell::new(Vec::new());
        let outcome = until_up(
            "https://as.example",
            patience,
            |error| *error == Failed::NotUp,
            || {
                let answer = answers
                    .get(at.borrow().len())
                    .or(answers.last())
                    .copied()
                    .expect("an answer");
                at.borrow_mut().push(start.elapsed().as_secs());
                std::future::ready(answer)
            },
        )
        .await;
        (outcome, at.into_inner())
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_that_is_a_moment_later_is_read_again_after_growing_waits() {
        let late = [
            Err(Failed::NotUp),
            Err(Failed::NotUp),
            Err(Failed::NotUp),
            Ok("up"),
        ];
        let (outcome, at) = reads(Duration::from_mins(1), &late).await;
        assert_eq!(outcome, Ok("up"));
        assert_eq!(at, [0, 1, 3, 7]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_with_the_last_failure_once_the_patience_is_over() {
        let (outcome, at) = reads(Duration::from_secs(10), &[Err(Failed::NotUp)]).await;
        assert_eq!(outcome, Err(Failed::NotUp));
        assert_eq!(at, [0, 1, 3, 7, 10], "a last read when the patience ends");
    }

    #[tokio::test(start_paused = true)]
    async fn the_longest_wait_is_a_minute() {
        let (_outcome, at) = reads(Duration::from_secs(240), &[Err(Failed::NotUp)]).await;
        assert_eq!(at, [0, 1, 3, 7, 15, 31, 63, 123, 183, 240]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_wrong_answer_ends_the_wait_at_once() {
        let (outcome, at) = reads(Duration::from_mins(1), &[Err(Failed::Wrong)]).await;
        assert_eq!(outcome, Err(Failed::Wrong));
        assert_eq!(at, [0]);
        let turned = [Err(Failed::NotUp), Err(Failed::Wrong)];
        let (outcome, at) = reads(Duration::from_mins(1), &turned).await;
        assert_eq!(outcome, Err(Failed::Wrong));
        assert_eq!(at, [0, 1]);
    }

    #[tokio::test(start_paused = true)]
    async fn no_patience_reads_once() {
        let (outcome, at) = reads(Duration::ZERO, &[Err(Failed::NotUp)]).await;
        assert_eq!(outcome, Err(Failed::NotUp));
        assert_eq!(at, [0]);
    }
}
