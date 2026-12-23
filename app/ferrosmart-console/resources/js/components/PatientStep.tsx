// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Alert,
    AlertDescription,
    AuthHeading,
    Button,
    Field,
    FieldLabel,
    Input,
    Select,
    SelectContent,
    SelectItem,
    SelectTrigger,
    SelectValue,
    Tabs,
    TabsContent,
    TabsList,
    TabsTrigger,
} from '@ferrohealth/ui';
import { router } from '@inertiajs/react';
import { useState, type FormEvent, type ReactNode } from 'react';

import { PatientChoices } from '@/components/PatientChoices';
import { useConsoleMessages } from '@/lang';
import { lookup, type Unanswered } from '@/lib/lookup';
import type { PatientShown, Picker } from '@/types/global';

/**
 * The first step of a launch that needs a patient: the purpose of use first where the server lists
 * several, then the patient by search, from the ones chosen lately or the ones assigned to the
 * person (13.34, The patient, encounter and purpose). FerroSMART runs every search as the person.
 */
export function PatientStep({
    challenge,
    app,
    picker,
    purpose,
    onPurpose,
    chosen,
    onChoose,
    onContinue,
    cancel,
}: Readonly<{
    challenge: string;
    app: string;
    picker: Picker;
    purpose: string;
    onPurpose: (purpose: string) => void;
    chosen: PatientShown | null;
    onChoose: (patient: PatientShown) => void;
    onContinue: () => void;
    cancel: ReactNode;
}>) {
    const t = useConsoleMessages().picker;
    const [name, setName] = useState('');
    const [identifier, setIdentifier] = useState('');
    const [found, setFound] = useState<{ patients: PatientShown[]; more: boolean } | null>(null);
    const [searching, setSearching] = useState(false);
    const [problem, setProblem] = useState<Exclude<Unanswered, 'ended'> | null>(null);
    const choosesPurpose = picker.purposes.length > 0;
    const blocked = choosesPurpose && purpose === '';
    const search = async (event: FormEvent) => {
        event.preventDefault();
        setSearching(true);
        setProblem(null);
        const body: Record<string, string> = { challenge };
        if (name.trim()) body.name = name.trim();
        if (identifier.trim()) body.identifier = identifier.trim();
        if (purpose) body.purpose = purpose;
        const answer = await lookup<{ patients: PatientShown[]; more: boolean }>('/interaction/patients', body);
        setSearching(false);
        if ('found' in answer) {
            setFound(answer.found);
        } else if (answer.unanswered === 'ended') {
            router.reload();
        } else {
            // A search that failed found nothing: the result of the one before it goes.
            setFound(null);
            setProblem(answer.unanswered);
        }
    };
    const choices = (patients: readonly PatientShown[], label: string) => (
        <PatientChoices
            challenge={challenge}
            label={label}
            patients={patients}
            value={chosen?.id ?? ''}
            onChange={onChoose}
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
            {choosesPurpose ? (
                <Field>
                    <FieldLabel htmlFor="purpose">{t.purpose}</FieldLabel>
                    <Select
                        items={picker.purposes.map((option) => ({ value: option.code, label: option.display }))}
                        value={purpose === '' ? null : purpose}
                        onValueChange={(next) => typeof next === 'string' && onPurpose(next)}
                    >
                        <SelectTrigger id="purpose" className="w-full">
                            <SelectValue placeholder={t.choosePurpose} />
                        </SelectTrigger>
                        <SelectContent>
                            {picker.purposes.map((option) => (
                                <SelectItem key={option.code} value={option.code}>
                                    {option.display}
                                </SelectItem>
                            ))}
                        </SelectContent>
                    </Select>
                </Field>
            ) : null}
            <Tabs defaultValue="search" className="gap-4">
                <TabsList aria-label={t.ways}>
                    {tabs.map((tab) => (
                        <TabsTrigger key={tab.value} value={tab.value}>
                            {tab.label}
                        </TabsTrigger>
                    ))}
                </TabsList>
                <TabsContent value="search" className="flex flex-col gap-4">
                    <form onSubmit={(event) => void search(event)} className="flex flex-col gap-3">
                        <div className="grid gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
                            {picker.searchBy.includes('name') ? (
                                <Field>
                                    <FieldLabel htmlFor="search-name">{t.name}</FieldLabel>
                                    <Input
                                        id="search-name"
                                        autoComplete="off"
                                        value={name}
                                        onChange={(event) => setName(event.target.value)}
                                        disabled={blocked}
                                    />
                                </Field>
                            ) : null}
                            {picker.searchBy.includes('identifier') ? (
                                <Field>
                                    <FieldLabel htmlFor="search-identifier">{t.identifier}</FieldLabel>
                                    <Input
                                        id="search-identifier"
                                        autoComplete="off"
                                        value={identifier}
                                        onChange={(event) => setIdentifier(event.target.value)}
                                        disabled={blocked}
                                    />
                                </Field>
                            ) : null}
                            <Button
                                type="submit"
                                variant="outline"
                                disabled={blocked || searching || (name.trim() === '' && identifier.trim() === '')}
                            >
                                {t.search}
                            </Button>
                        </div>
                        {blocked ? <p className="text-sm text-muted-foreground">{t.purposeFirst}</p> : null}
                    </form>
                    {problem ? (
                        <Alert role="status">
                            <AlertDescription>{problem === 'refused' ? t.refused : t.unavailable}</AlertDescription>
                        </Alert>
                    ) : null}
                    {found === null ? null : (
                        <div className="flex flex-col gap-2">
                            <p className="text-sm text-muted-foreground" role="status">
                                {found.more
                                    ? t.foundMore(found.patients.length)
                                    : found.patients.length > 0
                                      ? t.found(found.patients.length)
                                      : t.noneFound}
                            </p>
                            {found.patients.length > 0 ? choices(found.patients, t.patients) : null}
                        </div>
                    )}
                </TabsContent>
                <TabsContent value="recent" className="flex flex-col gap-2">
                    <p className="text-sm text-muted-foreground">{t.recentLine}</p>
                    {choices(picker.recent, t.recent)}
                </TabsContent>
                <TabsContent value="assigned" className="flex flex-col gap-2">
                    <p className="text-sm text-muted-foreground">{t.assignedLine}</p>
                    {picker.assignedMore ? (
                        <p className="text-sm text-muted-foreground">{t.assignedMore(picker.assigned.length)}</p>
                    ) : null}
                    {choices(picker.assigned, t.assigned)}
                </TabsContent>
            </Tabs>
            <div className="sticky bottom-0 -mx-6 flex flex-col-reverse gap-3 border-t bg-card px-6 pt-4 sm:static sm:mx-0 sm:flex-row sm:justify-end sm:border-0 sm:px-0 sm:pt-0">
                {cancel}
                <Button type="button" onClick={onContinue} disabled={chosen === null || blocked}>
                    {chosen ? t.continueWith(chosen.name ?? t.noName) : t.continue}
                </Button>
            </div>
        </>
    );
}
