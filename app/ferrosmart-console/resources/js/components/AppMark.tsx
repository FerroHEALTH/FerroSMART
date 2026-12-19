// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { Avatar, AvatarFallback, AvatarImage } from '@ferrohealth/ui';

import { useConsoleMessages } from '@/lang';
import type { App } from '@/types/global';

/** An app's logo from its registration, or its initial where the page may not load one. */
export function AppMark({ app }: Readonly<{ app: App }>) {
    const t = useConsoleMessages();
    return (
        <Avatar className="size-10 rounded-lg">
            {app.logo ? <AvatarImage src={app.logo} alt={t.appLogo(app.name)} /> : null}
            <AvatarFallback className="rounded-lg" aria-label={t.appLogo(app.name)}>
                {app.name.slice(0, 1).toUpperCase()}
            </AvatarFallback>
        </Avatar>
    );
}
