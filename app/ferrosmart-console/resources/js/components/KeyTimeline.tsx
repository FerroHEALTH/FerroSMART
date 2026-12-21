// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { useFormat } from '@ferrohealth/ui';

import { useConsoleMessages } from '@/lang';
import type { KeyShown } from '@/types/trust';

/** One stretch of a key's life on the timeline. */
type Stretch = { phase: 'published' | 'signing' | 'retiring'; from: number; to: number };

/** The stretches of `key`, each ending where the next begins and the last at its known end or `now`. */
function stretches(key: KeyShown, now: number): Stretch[] {
    const at = (iso: string | null) => (iso ? Date.parse(iso) : null);
    const published = at(key.publishedAt) ?? now;
    const active = at(key.activeAt);
    const retiring = at(key.retiringAt);
    const end = at(key.retiresAt) ?? at(key.signsUntil) ?? now;
    const signsFrom = at(key.signsFrom);
    const out: Stretch[] = [];
    out.push({ phase: 'published', from: published, to: active ?? signsFrom ?? end });
    if (active !== null) out.push({ phase: 'signing', from: active, to: retiring ?? at(key.signsUntil) ?? now });
    if (retiring !== null) out.push({ phase: 'retiring', from: retiring, to: end });
    return out.filter((stretch) => stretch.to > stretch.from);
}

const tone: Record<Stretch['phase'], string> = {
    published: 'bg-muted-foreground/30',
    signing: 'bg-primary',
    retiring: 'bg-muted-foreground/60',
};

/** The keys over time: when each is published, signs and retires, with a text line for each stretch. */
export function KeyTimeline({ keys, now }: Readonly<{ keys: KeyShown[]; now: string }>) {
    const k = useConsoleMessages().keys;
    const { date } = useFormat();
    const today = Date.parse(now);
    const rows = keys.map((key) => ({ key, stretches: stretches(key, today) }));
    const all = rows.flatMap((row) => row.stretches);
    if (all.length === 0) return null;
    const start = Math.min(...all.map((stretch) => stretch.from), today);
    const end = Math.max(...all.map((stretch) => stretch.to), today);
    const width = Math.max(end - start, 1);
    const left = (at: number) => `${((at - start) / width) * 100}%`;
    const phases: Record<Stretch['phase'], string> = {
        published: k.published,
        signing: k.signing,
        retiring: k.retiring,
    };
    return (
        <div className="grid gap-3">
            <ul className="flex flex-wrap gap-4 text-xs text-muted-foreground" aria-hidden="true">
                {(['published', 'signing', 'retiring'] as const).map((phase) => (
                    <li key={phase} className="flex items-center gap-1.5">
                        <span className={`inline-block size-2.5 rounded-sm ${tone[phase]}`} />
                        {phases[phase]}
                    </li>
                ))}
            </ul>
            <ul className="grid gap-2">
                {rows.map(({ key, stretches: parts }) => (
                    <li key={key.kid ?? key.state} className="grid gap-1 sm:grid-cols-[10rem_1fr] sm:items-center">
                        <span className="truncate font-mono text-xs">
                            {key.alg} {key.kid}
                        </span>
                        <span className="relative h-3 rounded-sm bg-muted">
                            {parts.map((part) => (
                                <span
                                    key={part.phase}
                                    className={`absolute inset-y-0 rounded-sm ${tone[part.phase]}`}
                                    style={{
                                        left: left(part.from),
                                        width: `calc(${left(part.to)} - ${left(part.from)})`,
                                    }}
                                />
                            ))}
                            <span
                                className="absolute inset-y-[-2px] w-px bg-foreground"
                                style={{ left: left(today) }}
                                aria-hidden="true"
                            />
                        </span>
                        <span className="sr-only">
                            {parts
                                .map((part) =>
                                    k.span(
                                        phases[part.phase],
                                        date(new Date(part.from).toISOString()),
                                        date(new Date(part.to).toISOString()),
                                    ),
                                )
                                .join('; ')}
                        </span>
                    </li>
                ))}
            </ul>
        </div>
    );
}
