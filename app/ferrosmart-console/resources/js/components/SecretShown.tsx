// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Button,
    CopyButton,
    Dialog,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
} from '@ferrohealth/ui';

import { useConsoleMessages } from '@/lang';

/**
 * A client secret FerroSMART answered once, shown in a dialog with its copy button. It lives in the
 * page's state alone, so closing the dialog forgets it.
 */
export function SecretShown({
    secret,
    title,
    line,
    onDone,
}: Readonly<{ secret: string | null; title: string; line: string; onDone: () => void }>) {
    const p = useConsoleMessages().app;
    return (
        <Dialog open={secret !== null} onOpenChange={(open) => (open ? undefined : onDone())}>
            <DialogContent>
                <DialogHeader>
                    <DialogTitle>{title}</DialogTitle>
                    <DialogDescription>{line}</DialogDescription>
                </DialogHeader>
                <code className="text-xs break-all">{secret}</code>
                <DialogFooter>
                    {secret ? <CopyButton text={secret} label={p.copySecret} /> : null}
                    <Button type="button" onClick={onDone}>
                        {p.done}
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}
