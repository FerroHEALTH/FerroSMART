// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { Alert, AlertDescription } from '@ferrohealth/ui';

import { useConsoleMessages } from '@/lang';
import type { PickerProblem } from '@/types/global';

/** Why a step of the launch picker asks again, as the console answered the step's form. */
export function PickerProblemNotice({ problem }: Readonly<{ problem: PickerProblem | null }>) {
    const t = useConsoleMessages().picker.problems;
    return problem ? (
        <Alert role="status">
            <AlertDescription>{t[problem]}</AlertDescription>
        </Alert>
    ) : null;
}
