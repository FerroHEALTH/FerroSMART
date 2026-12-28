// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { useConsoleMessages } from '@/lang';
import type { Scope } from '@/types/global';

/** The scopes an app was given, each with what the app may do with it, as text. */
export function ScopeList({ scopes }: Readonly<{ scopes: Scope[] }>) {
    const t = useConsoleMessages().consent;
    return (
        <ul className="flex list-disc flex-col gap-1 pl-5 text-sm">
            {scopes.map((scope) => (
                <li key={scope.scope}>
                    {scope.words}
                    {scope.operations.length > 0 ? `: ${t.operations(scope.operations)}` : ''}
                </li>
            ))}
        </ul>
    );
}
