// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** The `XSRF-TOKEN` cookie the console sets, which a same-origin `POST` echoes. */
function xsrf(): string {
    const cookie = document.cookie.split('; ').find((part) => part.startsWith('XSRF-TOKEN='));
    return cookie ? decodeURIComponent(cookie.slice('XSRF-TOKEN='.length)) : '';
}

/**
 * Asks the console to open a masked identifier, and answers it, or null when the console refused
 * or could not be reached. The body, never the URL, carries the challenge and the sealed identifier,
 * so neither the history nor a log line holds them; the console logs the reveal.
 */
export async function reveal(challenge: string, sealed: string): Promise<string | null> {
    try {
        const response = await fetch('/interaction/reveal', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'content-type': 'application/json', accept: 'application/json', 'x-xsrf-token': xsrf() },
            body: JSON.stringify({ challenge, sealed }),
        });
        if (!response.ok) return null;
        const answer: unknown = await response.json();
        return typeof answer === 'object' && answer !== null && 'value' in answer && typeof answer.value === 'string'
            ? answer.value
            : null;
    } catch {
        return null;
    }
}
