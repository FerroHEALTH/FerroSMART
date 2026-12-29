// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! Whose turn it is to ask a provider about a person at a refresh
//! (`docs/architecture.md` §13.6 item 15).
//!
//! Each provider has a few turns of its own, since a refresh that asks holds a
//! connection to the store. A provider that gave no answer is asked by one
//! refresh at a time until it answers again, and the others go on without
//! waiting. No specification governs this: our own design.

use tokio::sync::{AcquireError, Semaphore, SemaphorePermit, watch};

/// The turns of the refreshes that ask one provider.
#[derive(Debug)]
pub(crate) struct Turns {
    /// The turns while it answers.
    free: Semaphore,
    /// The one turn while it is silent.
    probe: Semaphore,
    /// Whether it gave no answer when it was last asked.
    silent: watch::Sender<bool>,
}

/// A turn to ask a provider.
#[derive(Debug)]
pub(super) enum Turn<'a> {
    /// One of the turns of a provider that answers.
    Free(SemaphorePermit<'a>),
    /// The one turn of a silent provider.
    Probe(SemaphorePermit<'a>),
}

impl<'a> Turn<'a> {
    /// Gives the turn to the next refresh once the store's connection is
    /// let go, and returns it when the provider is silent: nobody else asks
    /// that one before it is heard.
    pub(super) fn let_go(self) -> Option<SemaphorePermit<'a>> {
        match self {
            Self::Free(turn) => {
                drop(turn);
                None
            }
            Self::Probe(turn) => Some(turn),
        }
    }
}

impl Turns {
    /// Returns `each` turns for one provider.
    pub(crate) fn new(each: usize) -> Self {
        Self {
            free: Semaphore::new(each),
            probe: Semaphore::new(1),
            silent: watch::Sender::new(false),
        }
    }

    /// Waits for a turn; none once the provider is silent and another
    /// refresh is asking it.
    ///
    /// # Errors
    /// Returns [`AcquireError`] when the turns are closed, which nothing does.
    pub(super) async fn next(&self) -> Result<Option<Turn<'_>>, AcquireError> {
        let mut silence = self.silent.subscribe();
        if *silence.borrow_and_update() {
            // NOTE: our own design, a turn that is taken is the answer here: the refresh
            // that holds it is asking.
            return Ok(self.probe.try_acquire().ok().map(Turn::Probe));
        }
        // The silence goes first: the refresh that met it gives its turn back in the same
        // moment.
        tokio::select! {
            biased;
            _ = silence.wait_for(|silent| *silent) => Ok(None),
            turn = self.free.acquire() => turn.map(Turn::Free).map(Some),
        }
    }

    /// Records whether the provider answered when it was asked.
    pub(super) fn heard(&self, answered: bool) {
        self.silent.send_replace(!answered);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_silent_provider_is_asked_by_one_at_a_time_until_it_answers() {
        let turns = Turns::new(2);
        let first = turns.next().await.expect("open").expect("a turn");
        assert!(first.let_go().is_none(), "a free turn is given on");
        turns.heard(false);
        let asking = turns.next().await.expect("open").expect("the one turn");
        assert!(turns.next().await.expect("open").is_none(), "one asks");
        let asking = asking.let_go();
        assert!(asking.is_some(), "and keeps the turn to the end");
        assert!(turns.next().await.expect("open").is_none());
        turns.heard(true);
        drop(asking);
        let one = turns.next().await.expect("open");
        let other = turns.next().await.expect("open");
        assert!(matches!(
            (one, other),
            (Some(Turn::Free(_)), Some(Turn::Free(_)))
        ));
    }

    #[tokio::test]
    async fn who_waits_for_a_turn_goes_on_once_the_provider_is_silent() {
        let turns = Turns::new(1);
        let asking = turns.next().await.expect("open").expect("a turn");
        let (waiting, ()) = tokio::join!(turns.next(), async {
            turns.heard(false);
            drop(asking);
        });
        assert!(waiting.expect("open").is_none());
    }
}
