// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Button,
    Item,
    ItemActions,
    ItemContent,
    ItemMedia,
    MaskedIdentifier,
    PersonSummary,
    RadioGroup,
    RadioGroupItem,
    StatusBadge,
    useFormat,
} from '@ferrohealth/ui';
import { useId } from 'react';

import { useConsoleMessages } from '@/lang';
import { lookup } from '@/lib/lookup';
import type { PatientShown } from '@/types/global';

/** A patient's words as every list names them: the name, then birth date and sex. */
export function usePatientWords(): (patient: PatientShown) => { name: string; birthDate: string; sex: string } {
    const t = useConsoleMessages().picker;
    const format = useFormat();
    // A FHIR date may be a year or a month alone; only a full date is written in the page's format.
    const date = (value: string) => (/^\d{4}-\d{2}-\d{2}$/.test(value) ? format.date(value) : value);
    return (patient) => ({
        // An openEHR record holds no name, so the end of its number tells one from another.
        name: patient.name ?? (patient.identifier?.last ? t.numbered(patient.identifier.last) : t.noName),
        birthDate: patient.birthDate
            ? t.born(date(patient.birthDate))
            : patient.created
              ? t.created(date(patient.created.slice(0, 10)))
              : t.born(t.unknown),
        sex: t.sex[patient.sex ?? 'unknown'] ?? patient.sex ?? t.sex.unknown ?? '',
    });
}

/** What a patient's record is, in words, when it is not simply in use. */
export function RecordState({ patient }: Readonly<{ patient: PatientShown }>) {
    const t = useConsoleMessages().picker;
    if (patient.merged) return <StatusBadge tone="warn">{t.merged}</StatusBadge>;
    return patient.inactive ? <StatusBadge tone="warn">{t.inactive}</StatusBadge> : null;
}

/**
 * The patients to choose from, one radio row each: the patient as every list names them, and their
 * identifier masked behind Reveal, which the console opens and logs. A merged record is no choice: its
 * row names the record to use in its place, and offers it.
 */
export function PatientChoices({
    challenge,
    label,
    patients,
    value,
    onChange,
}: Readonly<{
    challenge: string;
    label: string;
    patients: readonly PatientShown[];
    value: string;
    onChange: (patient: PatientShown) => void;
}>) {
    const t = useConsoleMessages().picker;
    const words = usePatientWords();
    const prefix = useId();
    return (
        <RadioGroup
            aria-label={label}
            value={value}
            onValueChange={(next) => {
                const patient = patients.find((candidate) => candidate.id === next);
                if (patient) onChange(patient);
            }}
            className="gap-2"
        >
            {patients.map((patient, index) => {
                const id = `${prefix}-${index}`;
                const shown = words(patient);
                const into = patient.mergedInto;
                const instead = into ? words(into) : null;
                return (
                    <Item
                        key={patient.id}
                        variant="outline"
                        size="sm"
                        data-checked={patient.id === value ? '' : undefined}
                        className="data-checked:bg-muted"
                    >
                        <ItemMedia>
                            {patient.merged ? (
                                <span className="size-4" aria-hidden="true" />
                            ) : (
                                <RadioGroupItem id={id} value={patient.id} aria-labelledby={`${id}-label`} />
                            )}
                        </ItemMedia>
                        <ItemContent>
                            <label
                                id={`${id}-label`}
                                htmlFor={patient.merged ? undefined : id}
                                className={patient.merged ? undefined : 'cursor-pointer'}
                            >
                                <PersonSummary name={shown.name} birthDate={shown.birthDate} sex={shown.sex} />
                                <RecordState patient={patient} />
                            </label>
                            {patient.merged ? (
                                <p className="text-sm text-muted-foreground">
                                    {instead ? t.mergedInto(instead.name, instead.birthDate) : t.mergedUnseen}
                                </p>
                            ) : null}
                            {into && instead ? (
                                <Button
                                    type="button"
                                    variant="outline"
                                    size="sm"
                                    className="self-start"
                                    aria-pressed={into.id === value}
                                    onClick={() => onChange(into)}
                                >
                                    {t.useRecord(instead.name)}
                                </Button>
                            ) : null}
                        </ItemContent>
                        {patient.identifier ? (
                            <ItemActions>
                                <MaskedIdentifier
                                    last={patient.identifier.last}
                                    label={t.identifierOf(shown.name)}
                                    reveal={async () => {
                                        const answer = await lookup<{ value: string }>('/interaction/reveal', {
                                            challenge,
                                            sealed: patient.identifier?.sealed ?? '',
                                        });
                                        return 'found' in answer ? answer.found.value : null;
                                    }}
                                />
                            </ItemActions>
                        ) : null}
                    </Item>
                );
            })}
        </RadioGroup>
    );
}
