// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    AuthHeading,
    Button,
    ChoiceField,
    Field,
    FieldLabel,
    Input,
    Tabs,
    TabsContent,
    TabsList,
    TabsTrigger,
} from '@ferrohealth/ui';
import { Form } from '@inertiajs/react';
import { useId, useState, type ReactNode } from 'react';

import { CsrfField } from '@/components/CsrfField';
import { PatientChoices } from '@/components/PatientChoices';
import { PickerProblemNotice } from '@/components/PickerProblemNotice';
import { useConsoleMessages } from '@/lang';
import type { ConsentStep, PatientShown, Picker } from '@/types/global';

/**
 * The first step of a launch that needs a patient: the purpose of use where the server lists
 * several, then the patient by search, from the ones chosen lately or the ones assigned to the
 * person (13.34, The patient, encounter and purpose). One form carries the step, posted to the
 * page's own address: Search answers with the patients found, Continue with the next step, so the
 * step works without script. FerroSMART runs every search as the person.
 */
export function PatientStep({
    challenge,
    app,
    picker,
    step,
    cancel,
}: Readonly<{
    challenge: string;
    app: string;
    picker: Picker;
    step: Extract<ConsentStep, { name: 'patient' }>;
    cancel: ReactNode;
}>) {
    const t = useConsoleMessages().picker;
    const form = useId();
    const [purpose, setPurpose] = useState(step.purpose ?? '');
    const [chosen, setChosen] = useState('');
    const found = step.search?.found ?? null;
    const lists = [found ?? [], picker.recent, picker.assigned];
    const patient: PatientShown | undefined = lists.flat().find((candidate) => candidate.sealed === chosen);
    const choices = (patients: readonly PatientShown[], label: string) => (
        <PatientChoices
            challenge={challenge}
            label={label}
            patients={patients}
            value={chosen}
            onChange={(next) => setChosen(next.sealed)}
        />
    );
    const tabs = [
        { value: 'search', label: t.search },
        ...(picker.recent.length > 0 ? [{ value: 'recent', label: t.recent }] : []),
        ...(picker.assigned.length > 0 ? [{ value: 'assigned', label: t.assigned }] : []),
    ];
    return (
        <>
            <AuthHeading title={t.patientTitle} line={t.patientLine(app)} />
            <Form
                id={form}
                action={`/interaction?challenge=${encodeURIComponent(challenge)}`}
                method="post"
                className="flex flex-col gap-4"
            >
                <CsrfField />
                <input type="hidden" name="challenge" value={challenge} />
                {picker.purposes.length > 0 ? (
                    <ChoiceField
                        legend={t.purpose}
                        name="purpose"
                        choices={picker.purposes.map((option) => ({ value: option.code, title: option.display }))}
                        value={purpose}
                        onChange={setPurpose}
                    />
                ) : null}
                <PickerProblemNotice problem={step.problem} />
                <Tabs defaultValue="search" className="gap-4">
                    <TabsList aria-label={t.ways}>
                        {tabs.map((tab) => (
                            <TabsTrigger key={tab.value} value={tab.value}>
                                {tab.label}
                            </TabsTrigger>
                        ))}
                    </TabsList>
                    <TabsContent value="search" className="flex flex-col gap-4">
                        <div className="grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
                            {picker.searchBy.includes('name') ? (
                                <Field>
                                    <FieldLabel htmlFor="search-name">{t.name}</FieldLabel>
                                    <Input
                                        id="search-name"
                                        name="name"
                                        autoComplete="off"
                                        defaultValue={step.search?.name ?? ''}
                                    />
                                </Field>
                            ) : null}
                            {picker.searchBy.includes('identifier') ? (
                                <Field>
                                    <FieldLabel htmlFor="search-identifier">{t.identifier}</FieldLabel>
                                    <Input
                                        id="search-identifier"
                                        name="identifier"
                                        autoComplete="off"
                                        defaultValue={step.search?.identifier ?? ''}
                                    />
                                </Field>
                            ) : null}
                            <Button type="submit" name="step" value="search" variant="outline">
                                {t.search}
                            </Button>
                        </div>
                        {found === null ? null : (
                            <div className="flex flex-col gap-2">
                                <p className="text-sm text-muted-foreground" role="status">
                                    {found.length > 0 ? t.found(found.length) : t.noneFound}
                                </p>
                                {found.length > 0 ? choices(found, t.patients) : null}
                            </div>
                        )}
                    </TabsContent>
                    <TabsContent value="recent" className="flex flex-col gap-2">
                        <p className="text-sm text-muted-foreground">{t.recentLine}</p>
                        {choices(picker.recent, t.recent)}
                    </TabsContent>
                    <TabsContent value="assigned" className="flex flex-col gap-2">
                        <p className="text-sm text-muted-foreground">{t.assignedLine}</p>
                        {choices(picker.assigned, t.assigned)}
                    </TabsContent>
                </Tabs>
            </Form>
            <div className="sticky bottom-0 -mx-6 flex flex-col-reverse gap-3 border-t bg-card px-6 pt-4 sm:static sm:mx-0 sm:flex-row sm:justify-end sm:border-0 sm:px-0 sm:pt-0">
                {cancel}
                <Button type="submit" form={form} name="step" value="patient">
                    {patient ? t.continueWith(patient.name ?? t.noName) : t.continue}
                </Button>
            </div>
        </>
    );
}
