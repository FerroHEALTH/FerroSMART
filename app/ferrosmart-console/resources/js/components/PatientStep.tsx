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
import { router, usePage } from '@inertiajs/react';
import { useRef, useState, type FormEvent, type ReactNode } from 'react';

import { PatientChoices } from '@/components/PatientChoices';
import { ReasonField, stated } from '@/components/ReasonField';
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
    representative,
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
    representative: boolean;
    picker: Picker;
    purpose: string;
    onPurpose: (purpose: string) => void;
    chosen: PatientShown | null;
    onChoose: (patient: PatientShown, reason: string) => void;
    onContinue: () => void;
    cancel: ReactNode;
}>) {
    const messages = useConsoleMessages().picker;
    const organisation = usePage().props.site?.organisation;
    const represent = messages.represent;
    // Who opens a record on its server's word types a number, and is told alike of no record and of a refused one.
    const t = representative
        ? {
              ...messages,
              patientTitle: represent.title,
              patientLine: represent.line,
              ways: represent.ways,
              identifier: represent.number,
              recentLine: represent.recentLine,
              found: represent.found,
              patients: represent.records,
              noneFound: represent.none(organisation || represent.keeper),
          }
        : messages;
    const [name, setName] = useState('');
    const [identifier, setIdentifier] = useState('');
    const numberField = useRef<HTMLInputElement>(null);
    const [found, setFound] = useState<{ patients: PatientShown[]; more: boolean; reason: string } | null>(null);
    const [searching, setSearching] = useState(false);
    const [problem, setProblem] = useState<Exclude<Unanswered, 'ended' | 'reason'> | null>(null);
    // The reason is for the one number the server asked it for: another number drops it.
    const [asked, setAsked] = useState(false);
    const [reason, setReason] = useState('');
    const lookFor = (number: string) => {
        setIdentifier(number);
        setAsked(false);
        setReason('');
    };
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
        if (asked) body.reason = reason.trim();
        const answer = await lookup<{ patients: PatientShown[]; more: boolean }>('/interaction/patients', body);
        setSearching(false);
        if ('found' in answer) {
            setFound({ ...answer.found, reason: body.reason ?? '' });
            lookFor(identifier);
        } else if (answer.unanswered === 'ended') {
            router.reload();
        } else {
            // A search that failed found nothing: the result of the one before it goes.
            setFound(null);
            if (answer.unanswered === 'reason') {
                setAsked(true);
            } else {
                if (answer.unanswered === 'denied') lookFor(identifier);
                setProblem(answer.unanswered);
            }
        }
    };
    const choices = (patients: readonly PatientShown[], label: string, given = '') => (
        <PatientChoices
            challenge={challenge}
            label={label}
            patients={patients}
            value={chosen?.id ?? ''}
            onChange={(patient) => onChoose(patient, given)}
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
                                        ref={numberField}
                                        autoComplete="off"
                                        value={identifier}
                                        onChange={(event) => lookFor(event.target.value)}
                                        disabled={blocked}
                                    />
                                </Field>
                            ) : null}
                            {asked ? (
                                <div className="col-span-full flex flex-col gap-3">
                                    <ReasonField value={reason} onChange={setReason} />
                                </div>
                            ) : null}
                            <Button
                                type="submit"
                                variant="outline"
                                disabled={
                                    blocked ||
                                    searching ||
                                    (asked && !stated(reason)) ||
                                    (name.trim() === '' && identifier.trim() === '')
                                }
                            >
                                {t.search}
                            </Button>
                            {asked ? (
                                <Button
                                    type="button"
                                    variant="ghost"
                                    onClick={() => {
                                        lookFor('');
                                        numberField.current?.focus();
                                    }}
                                >
                                    {t.reason.another}
                                </Button>
                            ) : null}
                        </div>
                        {blocked ? <p className="text-sm text-muted-foreground">{t.purposeFirst}</p> : null}
                    </form>
                    {problem ? (
                        <Alert role="status">
                            <AlertDescription>
                                {problem === 'limited' ? represent.limited : t[problem]}
                            </AlertDescription>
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
                            {found.patients.length > 0 ? choices(found.patients, t.patients, found.reason) : null}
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
                    {chosen?.name ? t.continueWith(chosen.name) : t.continue}
                </Button>
            </div>
        </>
    );
}
