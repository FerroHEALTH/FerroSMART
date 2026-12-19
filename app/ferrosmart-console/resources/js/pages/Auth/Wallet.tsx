// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    AuthHeading,
    AuthLayout,
    Button,
    Item,
    ItemContent,
    ItemDescription,
    ItemTitle,
    Spinner,
    useFormat,
} from '@ferrohealth/ui';
import { Head, usePoll } from '@inertiajs/react';
import { CheckIcon, WalletIcon } from 'lucide-react';
import { useEffect } from 'react';

import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';
import type { App } from '@/types/global';

/** A wallet sign-in under way (`views::WalletSignIn`). */
export type WalletSignInProps = {
    app: App | null;
    label: string;
    state: 'waiting' | 'presented';
    link: string | null;
    page: string | null;
    claims: string[];
    expiresAt: number;
};

/**
 * The EUDI Wallet sign-in once the person chose it: the wallet is opened on this device, by the
 * link (OpenID4VP 1.0 §5.10) or through FerroSMART's own page for the Digital Credentials API
 * (HAIP 1.0 §5.2). The page reads the challenge again until the wallet presented. No QR code is
 * drawn, because a cross-device login is refused (13.34, The EUDI Wallet).
 */
export default function Wallet({ wallet }: Readonly<{ wallet: WalletSignInProps }>) {
    const t = useConsoleMessages().wallet;
    const format = useFormat();
    const waiting = wallet.state === 'waiting';
    const { stop } = usePoll(3000, { only: ['wallet'] }, { autoStart: waiting });
    useEffect(() => {
        if (!waiting) stop();
    }, [waiting, stop]);
    const open = wallet.page ?? wallet.link;
    if (!waiting) {
        return (
            <AuthLayout {...useAuthFrame()} size="md" hint={t.checked}>
                <Head title={t.presentedTitle} />
                <AuthHeading icon={<CheckIcon aria-hidden />} title={t.presentedTitle} line={t.presentedLine} />
            </AuthLayout>
        );
    }
    return (
        <AuthLayout {...useAuthFrame()} size="md" hint={t.checked}>
            <Head title={t.title} />
            <AuthHeading icon={<WalletIcon aria-hidden />} title={t.title} line={t.line(wallet.app?.name ?? null)} />
            <ol className="flex list-decimal flex-col gap-1 ps-5 text-sm text-muted-foreground">
                <li>{t.stepOpen}</li>
                <li>{t.stepCheck}</li>
                <li>{t.stepShare}</li>
            </ol>
            {wallet.claims.length > 0 ? (
                <Item variant="muted" size="sm">
                    <ItemContent>
                        <ItemTitle>{t.asked}</ItemTitle>
                        <ItemDescription>
                            {wallet.claims.map((claim) => t.claims[claim] ?? claim).join(', ')}
                        </ItemDescription>
                    </ItemContent>
                </Item>
            ) : null}
            {open ? (
                <Button className="w-full" render={<a href={open} />} nativeButton={false}>
                    {t.open}
                </Button>
            ) : null}
            <p className="flex items-center justify-center gap-2 text-sm text-muted-foreground" role="status">
                <Spinner aria-hidden />
                {t.waiting(format.time(new Date(wallet.expiresAt * 1000).toISOString()))}
            </p>
        </AuthLayout>
    );
}
