// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { PageHeader, toast } from '@ferrohealth/ui';
import { Head, router, setLayoutProps } from '@inertiajs/react';
import { useState } from 'react';

import { AppForm } from '@/components/AppForm';
import { SecretShown } from '@/components/SecretShown';
import { useConsoleMessages } from '@/lang';
import type { Provider, Saved } from '@/types/apps';

/** The page that registers an app; a secret FerroSMART issues is shown once before the app's page. */
export default function AppRegister({ providers }: Readonly<{ providers: Provider[] }>) {
    const t = useConsoleMessages();
    const r = t.registration;
    const [saved, setSaved] = useState<Saved | null>(null);
    setLayoutProps({ crumbs: [{ title: t.nav.apps, href: '/apps' }, { title: r.title }] });
    const open = (app: Saved) => {
        toast.success(r.saved);
        router.visit(`/apps/${encodeURIComponent(app.clientId)}`);
    };
    return (
        <>
            <Head title={r.title} />
            <PageHeader title={r.title} description={r.line} />
            <div className="max-w-3xl">
                <AppForm
                    form={{ registers: true }}
                    providers={providers}
                    onSaved={(app) => (app.secret ? setSaved(app) : open(app))}
                    onCancel={() => router.visit('/apps')}
                />
            </div>
            <SecretShown
                secret={saved?.secret ?? null}
                title={r.secretShown}
                line={r.secretShownLine}
                onDone={() => saved && open(saved)}
            />
        </>
    );
}
