// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Alert,
    AlertDescription,
    Button,
    Checkbox,
    ChoiceField,
    Field,
    FieldDescription,
    FieldError,
    FieldGroup,
    FieldLabel,
    FieldLegend,
    FieldSet,
    Input,
    SwitchField,
    Textarea,
} from '@ferrohealth/ui';
import { XIcon } from 'lucide-react';
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';

import { useConsoleMessages } from '@/lang';
import { submit } from '@/lib/lookup';
import type { AppShown, Problem, Provider, RegistrationAuthentication, RegistrationShape, Saved } from '@/types/apps';

/** What the form registers, or the app it edits. */
export type FormFor = { registers: true } | { registers: false; app: AppShown };

/** The form's values as the operator types them; a list is one address to a line. */
type Values = {
    name: string;
    clientId: string;
    shape: RegistrationShape;
    authentication: RegistrationAuthentication;
    redirectUris: string;
    postLogoutRedirectUris: string;
    launchUri: string;
    jwksUri: string;
    logoUri: string;
    policyUri: string;
    tosUri: string;
    scopes: string[];
    resources: string;
    upstreams: string[];
    firstParty: boolean;
    pushed: boolean;
    dpop: boolean;
};

/** The fields a value is checked on, so a refusal lands on its own field. */
type FieldName = keyof Values;

/** The addresses an app that registered itself keeps as the open registration assigned them. */
const assigned: readonly FieldName[] = ['launchUri', 'resources'];

const methods: readonly RegistrationAuthentication[] = ['private_key_jwt', 'client_secret_basic'];

/** The values an app's registration starts the form with. */
function start(form: FormFor): Values {
    if (form.registers) {
        return {
            name: '',
            clientId: '',
            shape: 'confidential',
            authentication: 'private_key_jwt',
            redirectUris: '',
            postLogoutRedirectUris: '',
            launchUri: '',
            jwksUri: '',
            logoUri: '',
            policyUri: '',
            tosUri: '',
            scopes: ['openid', 'fhirUser', 'launch'],
            resources: '',
            upstreams: [],
            firstParty: false,
            pushed: false,
            dpop: false,
        };
    }
    const { app } = form;
    return {
        name: app.name,
        clientId: app.clientId,
        shape: 'confidential',
        authentication: app.authMethod === 'client_secret_basic' ? 'client_secret_basic' : 'private_key_jwt',
        redirectUris: app.redirectUris.join('\n'),
        postLogoutRedirectUris: app.postLogoutRedirectUris.join('\n'),
        launchUri: app.launchUri ?? '',
        jwksUri: app.keySet.at === 'url' ? app.keySet.url : '',
        logoUri: app.logoUri ?? '',
        policyUri: app.policyUri ?? '',
        tosUri: app.tosUri ?? '',
        scopes: app.scopes,
        resources: app.resources.join('\n'),
        upstreams: app.upstreams,
        firstParty: app.firstParty,
        pushed: app.pushed,
        dpop: app.dpop,
    };
}

/** The lines of `text`, trimmed, blank ones left out. */
function lines(text: string): string[] {
    return text
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => line !== '');
}

/** Whether `value` is a full address. */
function isAddress(value: string): boolean {
    return URL.canParse(value) && /^https?:$/.test(new URL(value).protocol);
}

/**
 * The fields whose values the form refuses before FerroSMART is asked, each with its words. The redirect
 * and sign-out addresses are left to FerroSMART, which takes a native app's own scheme (RFC 8252 §7.1).
 */
function check(values: Values, words: { required: string; notAddress: string }): Partial<Record<FieldName, string>> {
    const refused: Partial<Record<FieldName, string>> = {};
    if (values.name.trim() === '') refused.name = words.required;
    const single: FieldName[] = ['launchUri', 'jwksUri', 'logoUri', 'policyUri', 'tosUri'];
    for (const field of single) {
        const value = (values[field] as string).trim();
        if (value !== '' && !isAddress(value)) refused[field] = words.notAddress;
    }
    if (!lines(values.resources).every(isAddress)) refused.resources = words.notAddress;
    return refused;
}

/** One text field with its label, its line and the refusal it carries. */
function TextField({
    id,
    label,
    line,
    error,
    children,
}: Readonly<{ id: string; label: string; line?: string; error?: string; children: ReactNode }>) {
    return (
        <Field data-invalid={error ? true : undefined}>
            <FieldLabel htmlFor={id}>{label}</FieldLabel>
            {children}
            {line ? <FieldDescription>{line}</FieldDescription> : null}
            {error ? <FieldError id={`${id}-refused`}>{error}</FieldError> : null}
        </Field>
    );
}

/** The scope ceiling as chips, a scope added with Enter and removed with its button. */
function Scopes({ scopes, onChange }: Readonly<{ scopes: string[]; onChange: (scopes: string[]) => void }>) {
    const r = useConsoleMessages().registration;
    const [typed, setTyped] = useState('');
    const add = () => {
        const added = typed
            .trim()
            .split(/\s+/)
            .filter((scope) => scope !== '' && !scopes.includes(scope));
        if (added.length > 0) onChange([...scopes, ...added]);
        setTyped('');
    };
    return (
        <Field>
            <FieldLabel htmlFor="scope">{r.scopes}</FieldLabel>
            <ul className="flex flex-wrap gap-1" aria-label={r.scopes}>
                {scopes.map((scope) => (
                    <li
                        key={scope}
                        className="bg-muted inline-flex items-center gap-1 rounded-md py-0.5 pr-1 pl-2 font-mono text-xs"
                    >
                        {scope}
                        <button
                            type="button"
                            className="text-muted-foreground hover:text-foreground"
                            aria-label={r.removeScope(scope)}
                            onClick={() => onChange(scopes.filter((held) => held !== scope))}
                        >
                            <XIcon className="size-3.5" aria-hidden="true" />
                        </button>
                    </li>
                ))}
            </ul>
            <div className="flex gap-2">
                <Input
                    id="scope"
                    autoComplete="off"
                    className="font-mono"
                    value={typed}
                    onChange={(event) => setTyped(event.target.value)}
                    onKeyDown={(event) => {
                        if (event.key === 'Enter') {
                            event.preventDefault();
                            add();
                        }
                    }}
                />
                <Button type="button" variant="outline" onClick={add}>
                    {r.addScope}
                </Button>
            </div>
            <FieldDescription>{r.scopesLine}</FieldDescription>
        </Field>
    );
}

/**
 * The one form that registers an app and edits one: it checks what it can before FerroSMART is
 * asked, then places FerroSMART's own refusal (RFC 7591 §3.2.2) on the field it names.
 */
export function AppForm({
    form,
    providers,
    onSaved,
    onCancel,
}: Readonly<{
    form: FormFor;
    providers: readonly Provider[];
    onSaved: (saved: Saved) => void;
    onCancel: () => void;
}>) {
    const r = useConsoleMessages().registration;
    const [values, setValues] = useState<Values>(() => start(form));
    const [refused, setRefused] = useState<Partial<Record<FieldName, string>>>({});
    const [banner, setBanner] = useState<string | null>(null);
    const [busy, setBusy] = useState(false);
    // The answers that saved nothing: each takes the person to the field it is about, or to its line.
    const [refusals, setRefusals] = useState(0);
    const drawn = useRef<HTMLFormElement>(null);
    useEffect(() => {
        if (refusals === 0) return;
        const field = drawn.current?.querySelector<HTMLElement>('[aria-invalid="true"]');
        (field ?? drawn.current?.querySelector<HTMLElement>('[data-refusal]'))?.focus();
    }, [refusals]);
    const set = <K extends FieldName>(field: K, value: Values[K]) => setValues((held) => ({ ...held, [field]: value }));
    const choosesMethod = form.registers
        ? values.shape === 'confidential'
        : (methods as readonly string[]).includes(form.app.authMethod);
    // An app that registered itself holds what the open registration assigned it (RFC 7591 §5).
    const itself = !form.registers && form.app.registeredBy === 'self';
    const offered = [
        ...providers,
        ...values.upstreams
            .filter((name) => !providers.some((provider) => provider.name === name))
            .map((name) => ({ name, label: name })),
    ];
    const send = async (event: FormEvent) => {
        event.preventDefault();
        const checked = check(values, r);
        setRefused(checked);
        const count = Object.keys(checked).length;
        if (count > 0) {
            setBanner(r.fix(count));
            setRefusals((before) => before + 1);
            return;
        }
        setBanner(null);
        setBusy(true);
        const body = {
            name: values.name.trim(),
            client_id: form.registers ? values.clientId.trim() : undefined,
            shape: form.registers ? values.shape : undefined,
            authentication: choosesMethod ? values.authentication : undefined,
            redirect_uris: lines(values.redirectUris),
            post_logout_redirect_uris: lines(values.postLogoutRedirectUris),
            launch_uri: values.launchUri.trim(),
            jwks_uri: values.jwksUri.trim(),
            logo_uri: values.logoUri.trim(),
            policy_uri: values.policyUri.trim(),
            tos_uri: values.tosUri.trim(),
            scopes: values.scopes,
            resources: lines(values.resources),
            upstreams: values.upstreams,
            first_party: values.firstParty,
            pushed: values.pushed,
            dpop: values.dpop,
        };
        const path = form.registers ? '/apps' : `/apps/${encodeURIComponent(form.app.clientId)}`;
        const answer = await submit<Saved, Problem>(path, body);
        setBusy(false);
        if ('saved' in answer) {
            onSaved(answer.saved);
            return;
        }
        if ('refused' in answer) {
            const words = answer.refused.description ?? r.refused;
            if (answer.refused.field) {
                setRefused({ [answer.refused.field]: words });
                setBanner(r.fix(1));
            } else {
                setBanner(words);
            }
        } else {
            setBanner(answer.unanswered === 'refused' ? r.refused : r.unavailable);
        }
        setRefusals((before) => before + 1);
    };
    const text = (field: FieldName, id: string, label: string, line?: string) => (
        <TextField id={id} label={label} line={line} error={refused[field]}>
            <Input
                id={id}
                autoComplete="off"
                value={values[field] as string}
                disabled={itself && assigned.includes(field)}
                aria-invalid={refused[field] ? true : undefined}
                aria-describedby={refused[field] ? `${id}-refused` : undefined}
                onChange={(event) => set(field, event.target.value)}
            />
        </TextField>
    );
    const area = (field: FieldName, id: string, label: string, line: string) => (
        <TextField id={id} label={label} line={line} error={refused[field]}>
            <Textarea
                id={id}
                rows={3}
                className="font-mono text-xs"
                value={values[field] as string}
                disabled={itself && assigned.includes(field)}
                aria-invalid={refused[field] ? true : undefined}
                aria-describedby={refused[field] ? `${id}-refused` : undefined}
                onChange={(event) => set(field, event.target.value)}
            />
        </TextField>
    );
    return (
        <form ref={drawn} onSubmit={(event) => void send(event)} noValidate className="flex flex-col gap-6">
            {banner ? (
                <Alert variant="destructive" data-refusal tabIndex={-1} className="scroll-mt-20">
                    <AlertDescription>{banner}</AlertDescription>
                </Alert>
            ) : null}
            {itself ? (
                <Alert>
                    <AlertDescription>{r.itself}</AlertDescription>
                </Alert>
            ) : null}
            {form.registers ? (
                <ChoiceField
                    legend={r.kind}
                    name="shape"
                    choices={(Object.keys(r.shapes) as RegistrationShape[]).map((shape) => ({
                        value: shape,
                        title: r.shapes[shape].title,
                        description: r.shapes[shape].description,
                    }))}
                    value={values.shape}
                    onChange={(shape) => set('shape', shape as RegistrationShape)}
                />
            ) : null}
            <FieldSet>
                <FieldLegend>{r.app}</FieldLegend>
                <FieldGroup>
                    {text('name', 'name', r.name, r.nameLine)}
                    {form.registers ? text('clientId', 'client-id', r.clientId, r.clientIdLine) : null}
                    {text('logoUri', 'logo', r.logo, r.logoLine)}
                    {text('policyUri', 'policy', r.policy, r.policyLine)}
                    {text('tosUri', 'terms', r.terms)}
                </FieldGroup>
            </FieldSet>
            <FieldSet>
                <FieldLegend>{r.addresses}</FieldLegend>
                <FieldGroup>
                    {area('redirectUris', 'redirects', r.redirects, r.redirectsLine)}
                    {text('launchUri', 'launch', r.launch)}
                    {text('jwksUri', 'key-set', r.keySet, r.keySetLine)}
                    {area('postLogoutRedirectUris', 'sign-out', r.signOut, r.signOutLine)}
                </FieldGroup>
            </FieldSet>
            <FieldSet>
                <FieldLegend>{r.access}</FieldLegend>
                <FieldGroup>
                    {choosesMethod ? (
                        <ChoiceField
                            legend={r.authentication}
                            name="authentication"
                            choices={methods.map((method) => ({ value: method, title: r.methods[method] }))}
                            value={values.authentication}
                            onChange={(method) => set('authentication', method as RegistrationAuthentication)}
                        />
                    ) : null}
                    <Scopes scopes={values.scopes} onChange={(scopes) => set('scopes', scopes)} />
                    {area('resources', 'resources', r.resources, r.resourcesLine)}
                    <FieldSet>
                        <FieldLegend variant="label">{r.providers}</FieldLegend>
                        <FieldDescription>{r.providersLine}</FieldDescription>
                        {offered.map((provider) => (
                            <Field key={provider.name} orientation="horizontal">
                                <Checkbox
                                    id={`provider-${provider.name}`}
                                    checked={values.upstreams.includes(provider.name)}
                                    disabled={itself}
                                    onCheckedChange={(checked) =>
                                        set(
                                            'upstreams',
                                            checked
                                                ? [...values.upstreams, provider.name]
                                                : values.upstreams.filter((name) => name !== provider.name),
                                        )
                                    }
                                />
                                <FieldLabel htmlFor={`provider-${provider.name}`}>{provider.label}</FieldLabel>
                            </Field>
                        ))}
                    </FieldSet>
                </FieldGroup>
            </FieldSet>
            <FieldSet>
                <FieldLegend>{r.security}</FieldLegend>
                <FieldGroup>
                    {itself ? null : (
                        <SwitchField
                            label={r.firstParty}
                            description={r.firstPartyLine}
                            name="first-party"
                            checked={values.firstParty}
                            onChange={(checked) => set('firstParty', checked)}
                        />
                    )}
                    <SwitchField
                        label={r.pushed}
                        description={r.pushedLine}
                        name="pushed"
                        checked={values.pushed}
                        onChange={(checked) => set('pushed', checked)}
                    />
                    <SwitchField
                        label={r.dpop}
                        description={r.dpopLine}
                        name="dpop"
                        checked={values.dpop}
                        onChange={(checked) => set('dpop', checked)}
                    />
                </FieldGroup>
            </FieldSet>
            <div className="flex flex-wrap gap-2">
                <Button type="submit" disabled={busy}>
                    {form.registers ? r.submit : r.save}
                </Button>
                <Button type="button" variant="outline" onClick={onCancel}>
                    {r.cancel}
                </Button>
            </div>
        </form>
    );
}
