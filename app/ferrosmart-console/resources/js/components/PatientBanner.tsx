// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { Button, Item, ItemActions, ItemContent, PersonSummary } from '@ferrohealth/ui';

import { RecordState, usePatientWords } from '@/components/PatientChoices';
import { useConsoleMessages } from '@/lang';
import type { PatientShown } from '@/types/global';

/** The patient the launch is for, with the purpose of use, and Change to choose again where they were chosen. */
export function PatientBanner({
    patient,
    purpose,
    onChange,
}: Readonly<{ patient: PatientShown; purpose: string | null; onChange?: () => void }>) {
    const t = useConsoleMessages().picker;
    const shown = usePatientWords()(patient);
    return (
        <Item variant="muted" size="sm">
            <ItemContent>
                <PersonSummary
                    name={shown.name}
                    birthDate={shown.birthDate}
                    sex={purpose ? `${shown.sex} · ${purpose}` : shown.sex}
                />
                <RecordState patient={patient} />
            </ItemContent>
            {onChange ? (
                <ItemActions>
                    <Button type="button" variant="link" size="sm" onClick={onChange}>
                        {t.change}
                    </Button>
                </ItemActions>
            ) : null}
        </Item>
    );
}
