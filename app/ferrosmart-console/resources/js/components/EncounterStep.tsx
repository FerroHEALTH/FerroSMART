// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { Alert, AlertDescription, AuthHeading, Button, ChoiceField, Skeleton, useFormat } from '@ferrohealth/ui';
import { router } from '@inertiajs/react';
import { useEffect, useState, type ReactNode } from 'react';

import { useConsoleMessages } from '@/lang';
import { lookup, type Unanswered } from '@/lib/lookup';
import type { EncounterShown } from '@/types/global';

/**
 * The step of a launch that needs an encounter: the chosen patient's encounters the person may see,
 * the latest first. Going on without one takes `launch/encounter` out of the offer (13.34).
 */
export function EncounterStep({
    challenge,
    app,
    patient,
    banner,
    chosen,
    onChoose,
    onContinue,
}: Readonly<{
    challenge: string;
    app: string;
    patient: string;
    banner: ReactNode;
    chosen: string;
    onChoose: (encounter: string) => void;
    onContinue: (encounter: string) => void;
}>) {
    const t = useConsoleMessages().picker;
    const format = useFormat();
    const [found, setFound] = useState<EncounterShown[] | null>(null);
    const [more, setMore] = useState(false);
    const [problem, setProblem] = useState<Exclude<Unanswered, 'ended'> | null>(null);
    useEffect(() => {
        let live = true;
        void lookup<{ encounters: EncounterShown[]; more: boolean }>('/interaction/encounters', {
            challenge,
            patient,
        }).then((answer) => {
            if (!live) return;
            if ('found' in answer) {
                setFound(answer.found.encounters);
                setMore(answer.found.more);
            } else if (answer.unanswered === 'ended') {
                router.reload();
            } else {
                setProblem(answer.unanswered);
                setFound([]);
            }
        });
        return () => {
            live = false;
        };
    }, [challenge, patient]);
    const line = (encounter: EncounterShown) =>
        [encounter.start ? t.started(format.moment(encounter.start)) : null, encounter.status]
            .filter(Boolean)
            .join(' · ');
    return (
        <>
            <AuthHeading title={t.encounterTitle} line={t.encounterLine(app)} />
            {banner}
            {problem ? (
                <Alert role="status">
                    <AlertDescription>{problem === 'refused' ? t.refused : t.unavailable}</AlertDescription>
                </Alert>
            ) : null}
            {found === null ? (
                <div className="flex flex-col gap-2" aria-busy="true">
                    <Skeleton className="h-14 w-full" />
                    <Skeleton className="h-14 w-full" />
                </div>
            ) : found.length > 0 ? (
                <ChoiceField
                    legend={t.encounters}
                    name="encounter-choice"
                    choices={found.map((encounter) => ({
                        value: encounter.id,
                        title: encounter.kind,
                        description: line(encounter) || undefined,
                    }))}
                    value={chosen}
                    onChange={onChoose}
                />
            ) : problem ? null : (
                <p className="text-sm text-muted-foreground">{t.noEncounters}</p>
            )}
            {more && found && found.length > 0 ? (
                <p className="text-sm text-muted-foreground">{t.encountersMore(found.length)}</p>
            ) : null}
            <div className="sticky bottom-0 -mx-6 flex flex-col-reverse gap-3 border-t bg-card px-6 pt-4 sm:static sm:mx-0 sm:flex-row sm:justify-end sm:border-0 sm:px-0 sm:pt-0">
                <Button type="button" variant="outline" onClick={() => onContinue('')}>
                    {t.withoutEncounter}
                </Button>
                <Button type="button" onClick={() => onContinue(chosen)} disabled={chosen === ''}>
                    {t.continue}
                </Button>
            </div>
        </>
    );
}
