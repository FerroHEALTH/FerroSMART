// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import type { Tone } from '@ferrohealth/ui';

import type { ConsoleMessages } from '@/lang/en';

/** The badge tone of an `AuditEvent.outcome` code: success, a refusal, or a failure. */
export function outcomeTone(outcome: string): Tone {
    if (outcome === '0') return 'ok';
    return outcome === '4' ? 'warn' : 'bad';
}

/** The words of a record's event, or its code when the console has none. */
export function eventWords(event: string, a: ConsoleMessages['audit']): string {
    return a.events[event] ?? event;
}
