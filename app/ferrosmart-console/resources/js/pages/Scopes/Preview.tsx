// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Card,
    CardContent,
    CardHeader,
    CardTitle,
    EmptyState,
    Label,
    PageHeader,
    Select,
    SelectContent,
    SelectItem,
    SelectTrigger,
    SelectValue,
} from '@ferrohealth/ui';
import { Head, router, setLayoutProps } from '@inertiajs/react';
import { KeyRoundIcon } from 'lucide-react';

import { useConsoleMessages } from '@/lang';
import type { AppChoice } from '@/types/audit';
import type { ScopeWords } from '@/types/policy';

type Chosen = { app: string | null; role: string | null; language: string | null };

/** One choice of the preview: a labelled select whose change visits the page with it. */
function Choice({
    id,
    label,
    value,
    options,
    onChange,
}: Readonly<{
    id: string;
    label: string;
    value: string | null;
    options: { value: string; label: string }[];
    onChange: (value: string) => void;
}>) {
    return (
        <div className="flex min-w-0 flex-1 basis-48 flex-col gap-2">
            <Label htmlFor={id}>{label}</Label>
            <Select items={options} value={value} onValueChange={(next) => (next ? onChange(next) : undefined)}>
                <SelectTrigger id={id} className="w-full">
                    <SelectValue />
                </SelectTrigger>
                <SelectContent>
                    {options.map((option) => (
                        <SelectItem key={option.value} value={option.value}>
                            {option.label}
                        </SelectItem>
                    ))}
                </SelectContent>
            </Select>
        </div>
    );
}

/** The consent page as a person holding a role reads it when an app asks for its whole ceiling. */
export default function ScopesPreview({
    apps,
    roles,
    languages,
    app,
    role,
    language,
    offered,
}: Readonly<Chosen & { apps: AppChoice[]; roles: string[]; languages: string[]; offered: ScopeWords[] | null }>) {
    const t = useConsoleMessages();
    const p = t.consentPreview;
    setLayoutProps({ crumbs: [{ title: t.nav.scopes, href: '/scopes' }, { title: p.title }] });
    const visit = (next: Partial<Chosen>) => {
        const chosen = { app, role, language, ...next };
        router.get(
            '/scopes/preview',
            Object.fromEntries(Object.entries(chosen).filter((entry): entry is [string, string] => entry[1] !== null)),
            { preserveState: true },
        );
    };
    const name = apps.find((choice) => choice.clientId === app)?.clientName ?? app ?? '';
    const asked = offered?.filter((scope) => !scope.fixed) ?? [];
    const always = offered?.filter((scope) => scope.fixed) ?? [];
    const languageName = (tag: string) => new Intl.DisplayNames([tag], { type: 'language' }).of(tag) ?? tag;
    return (
        <>
            <Head title={p.title} />
            <PageHeader title={p.title} description={p.line} />
            <div className="flex flex-wrap gap-4">
                <Choice
                    id="preview-app"
                    label={p.app}
                    value={app}
                    options={apps.map((choice) => ({ value: choice.clientId, label: choice.clientName }))}
                    onChange={(next) => visit({ app: next })}
                />
                <Choice
                    id="preview-role"
                    label={p.role}
                    value={role}
                    options={roles.map((choice) => ({ value: choice, label: choice }))}
                    onChange={(next) => visit({ role: next })}
                />
                <Choice
                    id="preview-language"
                    label={p.language}
                    value={language}
                    options={languages.map((tag) => ({ value: tag, label: languageName(tag) }))}
                    onChange={(next) => visit({ language: next })}
                />
            </div>
            {offered === null ? (
                <EmptyState icon={<KeyRoundIcon aria-hidden="true" />} title={p.noChoice} />
            ) : (
                <>
                    <Card>
                        <CardHeader>
                            <p className="text-xs text-muted-foreground">{p.preview}</p>
                            <CardTitle>{p.ask(name)}</CardTitle>
                        </CardHeader>
                        <CardContent className="flex flex-col gap-4" lang={language ?? undefined}>
                            {asked.length > 0 ? (
                                <section className="flex flex-col gap-2">
                                    <h3 className="font-medium">{p.asked}</h3>
                                    <ul className="flex flex-col divide-y rounded-md border">
                                        {asked.map((scope) => (
                                            <li key={scope.scope} className="flex flex-col gap-0.5 px-3 py-2">
                                                <span className="font-medium">{scope.words}</span>
                                                {scope.operations.length > 0 ? (
                                                    <span className="text-xs text-muted-foreground">
                                                        {scope.operations.join(', ')}
                                                    </span>
                                                ) : null}
                                            </li>
                                        ))}
                                    </ul>
                                </section>
                            ) : (
                                <p className="text-sm text-muted-foreground">{p.nothing}</p>
                            )}
                            {always.length > 0 ? (
                                <p className="text-sm text-muted-foreground">
                                    {p.always}: {always.map((scope) => `${scope.words} (${scope.scope})`).join(', ')}
                                </p>
                            ) : null}
                        </CardContent>
                    </Card>
                    <Card>
                        <CardHeader>
                            <CardTitle>{p.source}</CardTitle>
                        </CardHeader>
                        <CardContent className="flex flex-col gap-3">
                            <table className="w-full text-sm">
                                <thead>
                                    <tr className="border-b text-left">
                                        <th className="py-2 pr-4 font-medium">{p.scope}</th>
                                        <th className="py-2 font-medium">{p.lineHeader}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {offered.map((scope) => (
                                        <tr key={scope.scope} className="border-b last:border-b-0">
                                            <td className="py-2 pr-4 align-top font-mono text-xs break-all">
                                                {scope.scope}
                                            </td>
                                            <td className="py-2" lang={language ?? undefined}>
                                                {scope.words}
                                            </td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                            <p className="text-xs text-muted-foreground">{p.ships}</p>
                        </CardContent>
                    </Card>
                </>
            )}
        </>
    );
}
