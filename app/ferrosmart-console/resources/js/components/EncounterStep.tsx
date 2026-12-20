// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AuthHeading, Button, ChoiceField, useFormat } from '@ferrohealth/ui';
import { Form } from '@inertiajs/react';
import { useId, useState, type ReactNode } from 'react';

import { CsrfField } from '@/components/CsrfField';
import { PickerProblemNotice } from '@/components/PickerProblemNotice';
import { useConsoleMessages } from '@/lang';
import type { ConsentStep, EncounterShown } from '@/types/global';

/**
 * The step of a launch that needs an encounter: the patient's encounters the person may see, the
 * latest first, as the console listed them. Its form posts the chosen patient sealed, never in
 * words; going on without an encounter takes `launch/encounter` out of the offer (13.34).
 */
export function EncounterStep({
    challenge,
    app,
    step,
    banner,
}: Readonly<{
    challenge: string;
    app: string;
    step: Extract<ConsentStep, { name: 'encounter' }>;
    banner: ReactNode;
}>) {
    const t = useConsoleMessages().picker;
    const format = useFormat();
    const form = useId();
    const [chosen, setChosen] = useState('');
    const line = (encounter: EncounterShown) =>
        [encounter.start ? t.started(format.moment(encounter.start)) : null, encounter.status]
            .filter(Boolean)
            .join(' · ');
    return (
        <>
            <AuthHeading title={t.encounterTitle} line={t.encounterLine(app)} />
            {banner}
            <Form
                id={form}
                action={`/interaction?challenge=${encodeURIComponent(challenge)}`}
                method="post"
                className="flex flex-col gap-4"
            >
                <CsrfField />
                <input type="hidden" name="challenge" value={challenge} />
                {step.patient ? <input type="hidden" name="patient" value={step.patient.sealed} /> : null}
                {step.purpose ? <input type="hidden" name="purpose" value={step.purpose} /> : null}
                <PickerProblemNotice problem={step.problem} />
                {step.encounters.length > 0 ? (
                    <ChoiceField
                        legend={t.encounters}
                        name="encounter"
                        choices={step.encounters.map((encounter) => ({
                            value: encounter.id,
                            title: encounter.kind,
                            description: line(encounter) || undefined,
                        }))}
                        value={chosen}
                        onChange={setChosen}
                    />
                ) : step.problem === 'refused' || step.problem === 'unavailable' ? null : (
                    <p className="text-sm text-muted-foreground">{t.noEncounters}</p>
                )}
            </Form>
            <div className="sticky bottom-0 -mx-6 flex flex-col-reverse gap-3 border-t bg-card px-6 pt-4 sm:static sm:mx-0 sm:flex-row sm:justify-end sm:border-0 sm:px-0 sm:pt-0">
                <Button type="submit" form={form} name="step" value="noEncounter" variant="outline">
                    {t.withoutEncounter}
                </Button>
                {step.encounters.length > 0 ? (
                    <Button type="submit" form={form} name="step" value="encounter">
                        {t.continue}
                    </Button>
                ) : null}
            </div>
        </>
    );
}
