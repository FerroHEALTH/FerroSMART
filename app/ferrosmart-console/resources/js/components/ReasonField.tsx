// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { Alert, AlertDescription, Field, FieldDescription, FieldError, FieldLabel, Textarea } from '@ferrohealth/ui';

import { useConsoleMessages } from '@/lang';

/** The most characters a reason holds (`picker::reason::MAX_CHARS`). */
const MOST = 1000;

/** How many characters of `reason` count, as FerroSMART counts them. */
const length = (reason: string) => Array.from(reason.trim()).length;

/** Whether `reason` can be sent: neither blank nor longer than it may be. */
export const stated = (reason: string) => length(reason) > 0 && length(reason) <= MOST;

/**
 * Asks why the person opens the record, once its server said that it wants a reason (13.34, The
 * patient, encounter and purpose). The answer stays in this page's memory and is sent in a body.
 */
export function ReasonField({ value, onChange }: Readonly<{ value: string; onChange: (reason: string) => void }>) {
    const t = useConsoleMessages().picker.reason;
    const count = length(value);
    const long = count > MOST;
    return (
        <>
            <Alert role="status">
                <AlertDescription>{t.asked}</AlertDescription>
            </Alert>
            <Field data-invalid={long ? true : undefined}>
                <FieldLabel htmlFor="reason">{t.question}</FieldLabel>
                <Textarea
                    id="reason"
                    rows={3}
                    autoFocus
                    autoComplete="off"
                    aria-describedby="reason-line"
                    aria-invalid={long ? true : undefined}
                    value={value}
                    // A header carries the reason, so it is one line.
                    onChange={(event) => onChange(event.target.value.replace(/\p{Cc}+/gu, ' '))}
                />
                <FieldDescription id="reason-line">
                    {t.line} <span className="block">{t.count(count, MOST)}</span>
                </FieldDescription>
                {long ? <FieldError>{t.long(MOST)}</FieldError> : null}
            </Field>
        </>
    );
}
