// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { AppLink, Item, ItemActions, ItemContent, PersonSummary } from '@ferrohealth/ui';

import { usePatientWords } from '@/components/PatientChoices';
import { useConsoleMessages } from '@/lang';
import type { PatientShown } from '@/types/global';

/**
 * The patient the launch is for, with the purpose of use, and Change, which draws the challenge's
 * page again from its first step. The link names the challenge alone, never the patient.
 */
export function PatientBanner({
    challenge,
    patient,
    purpose,
}: Readonly<{ challenge: string; patient: PatientShown; purpose: string | null }>) {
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
            </ItemContent>
            <ItemActions>
                <AppLink
                    href={`/interaction?challenge=${encodeURIComponent(challenge)}`}
                    className="text-sm font-medium text-primary underline-offset-4 hover:underline"
                >
                    {t.change}
                </AppLink>
            </ItemActions>
        </Item>
    );
}
