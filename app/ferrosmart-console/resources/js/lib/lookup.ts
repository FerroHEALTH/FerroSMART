// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** Why a lookup found nothing (`handlers::picker::Unanswered`). */
export type Unanswered = 'refused' | 'ended' | 'unavailable';

/** A lookup's answer: what it found, or why it found nothing. */
export type Answer<T> = { found: T } | { unanswered: Unanswered };

const unanswered = new Set<string>(['refused', 'ended', 'unavailable']);

/** The `XSRF-TOKEN` cookie the console sets, which a same-origin `POST` echoes. */
function xsrf(): string {
    const cookie = document.cookie.split('; ').find((part) => part.startsWith('XSRF-TOKEN='));
    return cookie ? decodeURIComponent(cookie.slice('XSRF-TOKEN='.length)) : '';
}

/**
 * Posts `body` to one of the console's lookups and reads its JSON answer. The body, never the URL,
 * carries the challenge and what is looked up, so neither the history nor a log line holds them.
 */
export async function lookup<T>(path: string, body: Record<string, string>): Promise<Answer<T>> {
    try {
        const response = await fetch(path, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'content-type': 'application/json', accept: 'application/json', 'x-xsrf-token': xsrf() },
            body: JSON.stringify(body),
        });
        const answer: unknown = await response.json();
        if (response.ok) {
            return { found: answer as T };
        }
        const error = typeof answer === 'object' && answer !== null && 'error' in answer ? answer.error : null;
        return {
            unanswered: typeof error === 'string' && unanswered.has(error) ? (error as Unanswered) : 'unavailable',
        };
    } catch {
        return { unanswered: 'unavailable' };
    }
}
