// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Item,
    ItemActions,
    ItemContent,
    ItemMedia,
    MaskedIdentifier,
    PersonSummary,
    RadioGroup,
    RadioGroupItem,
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
        name: patient.name ?? t.noName,
        birthDate: patient.birthDate
            ? t.born(date(patient.birthDate))
            : patient.created
              ? t.created(date(patient.created.slice(0, 10)))
              : t.born(t.unknown),
        sex: t.sex[patient.sex ?? 'unknown'] ?? patient.sex ?? t.sex.unknown ?? '',
    });
}

/**
 * The patients to choose from, one radio row each: the patient as every list names them, and their
 * identifier masked behind Reveal, which the console opens and logs.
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
                return (
                    <Item
                        key={patient.id}
                        variant="outline"
                        size="sm"
                        data-checked={patient.id === value ? '' : undefined}
                        className="data-checked:bg-muted"
                    >
                        <ItemMedia>
                            <RadioGroupItem id={id} value={patient.id} aria-labelledby={`${id}-label`} />
                        </ItemMedia>
                        <ItemContent>
                            <label id={`${id}-label`} htmlFor={id} className="cursor-pointer">
                                <PersonSummary name={shown.name} birthDate={shown.birthDate} sex={shown.sex} />
                            </label>
                        </ItemContent>
                        {patient.identifier ? (
                            <ItemActions>
                                <MaskedIdentifier
                                    masked={patient.identifier.masked}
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
