// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { usePage } from '@inertiajs/react';

/**
 * The session's CSRF token in a form's `_token` field, so the server-rendered form posts without
 * script as it does with it (laravel-rust 0.5 `csrf.md`, Forms).
 */
export function CsrfField() {
    const { csrfToken } = usePage().props;
    return csrfToken ? <input type="hidden" name="_token" value={csrfToken} /> : null;
}
