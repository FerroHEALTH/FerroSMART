// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { router } from '@inertiajs/react';

/** The CSRF token the root view wrote, read at the moment of use: it changes at each sign-in. */
export function csrfToken(): string {
    return document.querySelector<HTMLMetaElement>('meta[name="csrf-token"]')?.content ?? '';
}

/** Whether the session still holds, as `GET /session` answers. */
export async function isSignedIn(): Promise<boolean> {
    const answer = await fetch('/session', { credentials: 'same-origin', cache: 'no-store' });
    return answer.ok;
}

/** Keeps the operator's language in the session and redraws the page in it. */
export function changeLanguage(locale: string) {
    router.put('/language', { locale }, { preserveScroll: true });
}
