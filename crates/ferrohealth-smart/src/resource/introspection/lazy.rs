// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The introspection check of an issuer that has not been read yet, so a
//! product listens before its authorization server is up. No specification
//! governs this: our own design.

use std::sync::Arc;
use std::time::Duration;

use super::IntrospectionError;
use super::IntrospectionSettings;
use super::Introspector;
use crate::resource::Rejection;
use crate::resource::ResourceError;
use crate::resource::start::FirstRead;
use crate::resource::start::StartError;

/// How long a failed read is not repeated for another token.
const READ_INTERVAL: Duration = Duration::from_secs(60);

/// What a product adds to an introspection check.
type Prepare = Box<dyn Fn(Introspector) -> Introspector + Send + Sync>;

/// An introspection check whose metadata is read while the product starts,
/// or when the first token needs it ([`Introspector::lazy`]).
pub struct LazyIntrospector {
    /// What the deployment configured.
    settings: IntrospectionSettings,
    /// What the product adds to the check once it is read.
    prepare: Option<Prepare>,
    /// The check, once a read succeeded.
    check: FirstRead<Introspector>,
}

impl std::fmt::Debug for LazyIntrospector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LazyIntrospector")
            .field("issuer", &self.settings.issuer)
            .field("check", &self.check.get())
            .finish_non_exhaustive()
    }
}

impl Introspector {
    /// Returns an introspection check for `settings` that reads the issuer's
    /// metadata while the product starts, or when the first token needs it.
    ///
    /// The settings are checked here, so a broken rule still refuses the
    /// start. A token of an issuer that has not been read is refused with
    /// [`Rejection::Unread`] (`503`).
    ///
    /// # Errors
    ///
    /// Returns the [`IntrospectionError`] of
    /// [`IntrospectionSettings::validate`].
    pub fn lazy(settings: IntrospectionSettings) -> Result<LazyIntrospector, IntrospectionError> {
        settings.validate()?;
        Ok(LazyIntrospector {
            settings,
            prepare: None,
            check: FirstRead::default(),
        })
    }
}

impl LazyIntrospector {
    /// Returns this check passing the [`Introspector`] it reads through
    /// `prepare`, where a product adds its own values and resource types.
    #[must_use]
    pub fn prepared(
        mut self,
        prepare: impl Fn(Introspector) -> Introspector + Send + Sync + 'static,
    ) -> Self {
        self.prepare = Some(Box::new(prepare));
        self
    }

    /// Returns what the deployment configured.
    #[must_use]
    pub const fn settings(&self) -> &IntrospectionSettings {
        &self.settings
    }

    /// Returns the check, when a read has succeeded.
    #[must_use]
    pub fn get(&self) -> Option<&Arc<Introspector>> {
        self.check.get()
    }

    /// Returns the check, reading the issuer's metadata when no read has
    /// succeeded yet.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::Unread`] when the read fails, or failed within
    /// the last minute.
    pub async fn introspector(&self) -> Result<&Arc<Introspector>, Rejection> {
        self.check
            .for_token(&self.settings.issuer, READ_INTERVAL, || self.discover())
            .await
    }

    /// Reads the issuer while the product starts, as
    /// [`LazyResourceServer::read_at_start`](crate::resource::LazyResourceServer::read_at_start)
    /// does.
    ///
    /// # Errors
    ///
    /// Returns the [`StartError`] of a failure that waiting does not mend at
    /// once, and of the last failure once `patience` is over.
    pub async fn read_at_start(&self, patience: Duration) -> Result<(), StartError> {
        self.check
            .at_start(&self.settings.issuer, patience, || self.discover())
            .await
    }

    /// Reads the metadata and returns the check it makes.
    async fn discover(&self) -> Result<Introspector, ResourceError> {
        let check = Introspector::discover(self.settings.clone())
            .await
            .map_err(|source| ResourceError::Introspection {
                source: Box::new(source),
            })?;
        Ok(match &self.prepare {
            Some(prepare) => prepare(check),
            None => check,
        })
    }
}
