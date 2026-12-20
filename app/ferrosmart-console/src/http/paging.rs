// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

//! The page of a list a browser asks for: its number and its size, as the
//! table's pager names them. No specification governs the shape: our own
//! design.

use laravel::prelude::*;
use serde::Serialize;

/// The page sizes a list offers.
const SIZES: [u64; 3] = [25, 50, 100];

/// One page of a list: its number, from 1, and how many rows it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Paging {
    page: u64,
    size: u64,
}

impl Paging {
    /// The page the browser's `page` and `size` name, an empty value read
    /// as none: the first page of the smallest size.
    ///
    /// # Errors
    /// Fails with `422` for a page or a size the list does not offer.
    pub fn read(page: Option<String>, size: Option<String>) -> laravel::Result<Self> {
        let number = |text: Option<String>, default: u64| -> laravel::Result<u64> {
            text.filter(|text| !text.is_empty())
                .map_or(Ok(default), |text| text.parse::<u64>().ok().or_abort(422))
        };
        let page = number(page, 1)?;
        let size = number(size, SIZES[0])?;
        laravel::abort_if(page == 0 || !SIZES.contains(&size), 422)?;
        Ok(Self { page, size })
    }

    /// How many rows the page holds.
    #[must_use]
    pub const fn size(self) -> u64 {
        self.size
    }

    /// How many rows come before the page.
    #[must_use]
    pub const fn offset(self) -> u64 {
        (self.page - 1).saturating_mul(self.size)
    }
}
