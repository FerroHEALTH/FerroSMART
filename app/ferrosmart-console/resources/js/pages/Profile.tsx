// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Badge,
    Card,
    CardContent,
    CardDescription,
    CardHeader,
    CardTitle,
    DefinitionList,
    PageHeader,
    buttonVariants,
    useFormat,
} from '@ferrohealth/ui';
import { Head, setLayoutProps, usePage } from '@inertiajs/react';
import { ExternalLinkIcon } from 'lucide-react';

import { useConsoleMessages } from '@/lang';

/** The operator's account as their session holds it (`http::handlers::console::Account`). */
type Account = {
    signedInAt: number;
    idleSeconds: number;
    absoluteSeconds: number;
    scopes: string[];
    manage: string;
};

/** The operator's own account: who they are, how they signed in, what the sign-in holds, and their apps. */
export default function Profile({ account }: Readonly<{ account: Account }>) {
    const t = useConsoleMessages();
    const p = t.profile;
    const format = useFormat();
    const { operator, at } = usePage().props;
    setLayoutProps({ crumbs: [{ title: p.title }] });
    const now = Date.parse(at ?? new Date().toISOString());
    const ends = new Date(now + account.absoluteSeconds * 1000).toISOString();
    return (
        <>
            <Head title={p.title} />
            <PageHeader title={p.title} description={p.line} />
            <div className="grid gap-4 lg:grid-cols-2">
                <Card>
                    <CardHeader>
                        <CardTitle>{p.account}</CardTitle>
                        <CardDescription>{p.kept}</CardDescription>
                    </CardHeader>
                    <CardContent>
                        <DefinitionList
                            items={[
                                { id: 'name', label: p.name, value: operator?.name ?? p.unnamed },
                                { id: 'role', label: p.role, value: t.roles[operator?.role ?? 'person'] },
                            ]}
                        />
                    </CardContent>
                </Card>
                <Card>
                    <CardHeader>
                        <CardTitle>{p.session}</CardTitle>
                    </CardHeader>
                    <CardContent>
                        <DefinitionList
                            items={[
                                {
                                    id: 'signed-in',
                                    label: p.signedIn,
                                    value: format.moment(new Date(account.signedInAt * 1000).toISOString()),
                                },
                                {
                                    id: 'ends',
                                    label: p.ends,
                                    value: p.endsAt(format.moment(ends), format.duration(account.idleSeconds)),
                                },
                            ]}
                        />
                    </CardContent>
                </Card>
                <Card>
                    <CardHeader>
                        <CardTitle>{p.held}</CardTitle>
                        <CardDescription>{p.heldLine}</CardDescription>
                    </CardHeader>
                    <CardContent>
                        <ul className="flex flex-wrap gap-2" aria-label={p.held}>
                            {account.scopes.map((scope) => (
                                <li key={scope}>
                                    <Badge variant="outline" className="font-mono">
                                        {scope}
                                    </Badge>
                                </li>
                            ))}
                        </ul>
                    </CardContent>
                </Card>
                <Card>
                    <CardHeader>
                        <CardTitle>{p.apps}</CardTitle>
                        <CardDescription>{p.appsLine}</CardDescription>
                    </CardHeader>
                    <CardContent>
                        <a href={account.manage} className={buttonVariants({ variant: 'outline' })}>
                            {p.manage}
                            <ExternalLinkIcon aria-hidden="true" />
                        </a>
                    </CardContent>
                </Card>
            </div>
        </>
    );
}
