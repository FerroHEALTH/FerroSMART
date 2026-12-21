// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { useFormat } from '@ferrohealth/ui';

import { useConsoleMessages } from '@/lang';
import type { KeyShown, Rotation } from '@/types/trust';

/** One stretch of a key's life on the timeline; `to` is null while the stretch has no planned end. */
type Stretch = { phase: 'published' | 'signing' | 'retiring'; from: number; to: number | null };

/**
 * The stretches of `key` by the rotation plan: a next key signs from its hand-over for one period,
 * and an active key retires at its hand-over for the retirement. A key with no next key signs on.
 */
function stretches(key: KeyShown, rotation: Rotation, now: number): Stretch[] {
    const at = (iso: string | null) => (iso ? Date.parse(iso) : null);
    const period = rotation.period * 1000;
    const retirement = rotation.retirement * 1000;
    const published = at(key.publishedAt) ?? now;
    if (key.state === 'next') {
        const from = at(key.signsFrom);
        if (from === null) return [{ phase: 'published', from: published, to: null }];
        return [
            { phase: 'published', from: published, to: from },
            { phase: 'signing', from, to: from + period },
        ];
    }
    if (key.state === 'retiring') {
        const retiring = at(key.retiringAt) ?? now;
        return [{ phase: 'retiring', from: retiring, to: at(key.retiresAt) ?? retiring + retirement }];
    }
    const active = at(key.activeAt) ?? published;
    const until = at(key.signsUntil);
    const out: Stretch[] = [
        { phase: 'published', from: published, to: active },
        { phase: 'signing', from: active, to: until },
    ];
    if (until !== null) out.push({ phase: 'retiring', from: until, to: until + retirement });
    return out;
}

const tone: Record<Stretch['phase'], string> = {
    published: 'bg-muted-foreground/30',
    signing: 'bg-primary',
    retiring: 'bg-muted-foreground/60',
};

/** The keys over time: when each is published, signs and retires, with a text line for each stretch. */
export function KeyTimeline({ keys, rotation, now }: Readonly<{ keys: KeyShown[]; rotation: Rotation; now: string }>) {
    const k = useConsoleMessages().keys;
    const { date } = useFormat();
    const today = Date.parse(now);
    const rows = keys.map((key) => ({ key, stretches: stretches(key, rotation, today) }));
    const all = rows.flatMap((row) => row.stretches);
    if (all.length === 0) return null;
    const start = Math.min(...all.map((stretch) => stretch.from), today);
    const end = Math.max(...all.map((stretch) => stretch.to ?? stretch.from), today);
    const width = Math.max(end - start, 1);
    const left = (at: number) => `${((at - start) / width) * 100}%`;
    const phases: Record<Stretch['phase'], string> = {
        published: k.published,
        signing: k.signing,
        retiring: k.retiring,
    };
    const spoken = (part: Stretch) => {
        const from = date(new Date(part.from).toISOString());
        return part.to === null
            ? k.spanOn(phases[part.phase], from)
            : k.span(phases[part.phase], from, date(new Date(part.to).toISOString()));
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
                                        width: `calc(${left(part.to ?? end)} - ${left(part.from)})`,
                                    }}
                                />
                            ))}
                            <span
                                className="absolute inset-y-[-2px] w-px bg-foreground"
                                style={{ left: left(today) }}
                                aria-hidden="true"
                            />
                        </span>
                        <span className="sr-only">{parts.map(spoken).join('; ')}</span>
                    </li>
                ))}
            </ul>
        </div>
    );
}
