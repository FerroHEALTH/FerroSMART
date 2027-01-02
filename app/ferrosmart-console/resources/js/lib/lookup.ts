// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** Why a lookup found nothing (`handlers::picker::Unanswered`). */
export type Unanswered = 'refused' | 'denied' | 'reason' | 'limited' | 'ended' | 'unavailable';

/** A lookup's answer: what it found, or why it found nothing. */
export type Answer<T> = { found: T } | { unanswered: Unanswered };

/** A form's answer: what it saved, the refusal `P` it drew, or why it got neither. */
export type Submission<T, P> = { saved: T } | { refused: P } | { unanswered: Unanswered };

const unanswered = new Set<string>(['refused', 'denied', 'reason', 'limited', 'ended', 'unavailable']);

/** The `XSRF-TOKEN` cookie the console sets, which a same-origin `POST` echoes. */
function xsrf(): string {
    const cookie = document.cookie.split('; ').find((part) => part.startsWith('XSRF-TOKEN='));
    return cookie ? decodeURIComponent(cookie.slice('XSRF-TOKEN='.length)) : '';
}

/** Posts `body` as JSON to `path` and reads the status and the JSON answer; `null` when none came. */
async function post(path: string, body: unknown): Promise<{ status: number; answer: unknown } | null> {
    try {
        const response = await fetch(path, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'content-type': 'application/json', accept: 'application/json', 'x-xsrf-token': xsrf() },
            body: JSON.stringify(body),
        });
        return { status: response.status, answer: await response.json() };
    } catch {
        return null;
    }
}

/** Why an answer that is no success came: the `error` it names, `unavailable` for any other. */
function why(answer: unknown): Unanswered {
    const error = typeof answer === 'object' && answer !== null && 'error' in answer ? answer.error : null;
    return typeof error === 'string' && unanswered.has(error) ? (error as Unanswered) : 'unavailable';
}

/**
 * Posts `body` to one of the console's lookups and reads its JSON answer. The body, never the URL,
 * carries the challenge and what is looked up, so neither the history nor a log line holds them.
 */
export async function lookup<T>(path: string, body: Record<string, string>): Promise<Answer<T>> {
    const answered = await post(path, body);
    if (answered === null) return { unanswered: 'unavailable' };
    return answered.status < 300 ? { found: answered.answer as T } : { unanswered: why(answered.answer) };
}

/**
 * Posts a form's `body` and reads its answer: what was saved, or a `422` refusal that names its
 * `error`. A secret the answer carries stays in the caller's state and never reaches the history.
 */
export async function submit<T, P extends { error: string }>(path: string, body: unknown): Promise<Submission<T, P>> {
    const answered = await post(path, body);
    if (answered === null) return { unanswered: 'unavailable' };
    if (answered.status < 300) return { saved: answered.answer as T };
    const refused =
        answered.status === 422 && typeof answered.answer === 'object' && answered.answer !== null
            ? answered.answer
            : null;
    if (refused !== null && 'error' in refused && typeof refused.error === 'string') {
        return { refused: refused as P };
    }
    return { unanswered: why(answered.answer) };
}
