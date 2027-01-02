// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
    Button,
    Checkbox,
    Collapsible,
    CollapsibleContent,
    CollapsibleTrigger,
    Field,
    FieldContent,
    FieldDescription,
    FieldGroup,
    FieldLabel,
    FieldLegend,
    FieldSet,
    AuthLayout,
    NoticeBand,
    Stepper,
    Switch,
    type Step,
} from '@ferrohealth/ui';
import { Form, Head, usePage } from '@inertiajs/react';
import { ChevronDownIcon, ClockIcon } from 'lucide-react';
import { useId, useState, type ReactNode } from 'react';

import { AppMark } from '@/components/AppMark';
import { CsrfField } from '@/components/CsrfField';
import { AppLinks } from '@/components/AppLinks';
import { EncounterStep } from '@/components/EncounterStep';
import { Notice } from '@/components/Notice';
import { PatientBanner } from '@/components/PatientBanner';
import { PatientStep } from '@/components/PatientStep';
import { ReasonField, stated } from '@/components/ReasonField';
import { ScopeList } from '@/components/ScopeList';
import { useConsoleMessages } from '@/lang';
import { useAuthFrame } from '@/lib/auth';
import type { App, PatientShown, Picker, Scope } from '@/types/global';

/** The consent of a `consent` challenge (`views::Consent`). */
export type ConsentProps = {
    challenge: string;
    app: App;
    person: string | null;
    audience: string;
    asksConsent: boolean;
    basis: 'remembered' | 'administrative' | 'firstParty' | null;
    scopes: Scope[];
    fixed: Scope[];
    lasting: 'token' | 'online' | 'offline';
    rememberAllowed: boolean;
    fhirUserUnknown: boolean;
    ownRecordMerged: boolean;
    representative: boolean;
    remembered: boolean;
    rememberedScopes: string[];
    consentText: string | null;
    picker: Picker | null;
    inContext: { patient: PatientShown | null } | null;
};

/** A step of the consent: the patient, the encounter, and the decision. */
type StepName = 'patient' | 'encounter' | 'allow';

/**
 * Asks the person whether an app may use their data. A launch that needs context first walks the
 * person through the patient and the encounter (13.34, The patient, encounter and purpose); then
 * each resource scope has a box they may untick, the scopes every login shares sit behind a
 * disclosure, and the page says how long the access lasts and whether to remember the choice.
 * Allow is the one primary button (13.34, The decision; 13.6 item 3).
 */
export default function Consent({ consent }: Readonly<{ consent: ConsentProps }>) {
    const t = useConsoleMessages();
    const picker = consent.picker;
    const steps: StepName[] = [
        ...(picker?.needsPatient ? (['patient'] as const) : []),
        ...(picker?.needsEncounter ? (['encounter'] as const) : []),
        'allow',
    ];
    const [step, setStep] = useState<StepName>(steps[0] ?? 'allow');
    const [purpose, setPurpose] = useState(picker?.purpose?.code ?? '');
    const [patient, setPatient] = useState<PatientShown | null>(null);
    const [encounter, setEncounter] = useState('');
    // Why the person opens the chosen patient's record, kept in this page alone.
    const [reason, setReason] = useState('');
    const [asksReason, setAsksReason] = useState(false);
    const purposeWords =
        picker?.purposes.find((option) => option.code === purpose)?.display ?? picker?.purpose?.display ?? null;
    const patientId = patient?.id ?? picker?.patient ?? '';
    const banner = patient ? (
        <PatientBanner patient={patient} purpose={purposeWords} onChange={() => setStep('patient')} />
    ) : consent.inContext?.patient ? (
        <PatientBanner patient={consent.inContext.patient} purpose={purposeWords} />
    ) : consent.inContext ? (
        <p className="text-sm text-muted-foreground">{t.picker.unnamed}</p>
    ) : consent.representative ? (
        <p className="text-sm text-muted-foreground">{t.picker.represent.launched}</p>
    ) : null;
    const deny = (
        <Form action="/interaction/consent" method="post">
            {({ processing }) => (
                <>
                    <CsrfField />
                    <input type="hidden" name="challenge" value={consent.challenge} />
                    <input type="hidden" name="decision" value="reject" />
                    <Button type="submit" variant="outline" className="w-full" disabled={processing}>
                        {step === 'allow' ? t.consent.deny : t.picker.cancel}
                    </Button>
                </>
            )}
        </Form>
    );
    const position = steps.indexOf(step);
    const stepper: Step[] = steps.map((name, index) => ({
        id: name,
        title: name === 'patient' && consent.representative ? t.picker.represent.step : t.picker.step[name],
        state: index < position ? 'done' : index === position ? 'current' : 'todo',
    }));
    const hint = consent.representative
        ? t.picker.represent.logged
        : step === 'patient'
          ? t.picker.searchLogged
          : patientId
            ? t.picker.logged
            : t.consent.logged;
    return (
        <AuthLayout
            {...useAuthFrame()}
            hint={hint}
            size="lg"
            above={
                steps.length > 1 ? (
                    <Stepper label={t.picker.steps} steps={stepper} orientation="horizontal" />
                ) : undefined
            }
        >
            {step === 'patient' && picker ? (
                <>
                    <Head title={consent.representative ? t.picker.represent.title : t.picker.patientTitle} />
                    <Notice />
                    <PatientStep
                        challenge={consent.challenge}
                        app={consent.app.name}
                        representative={consent.representative}
                        picker={picker}
                        purpose={purpose}
                        onPurpose={setPurpose}
                        chosen={patient}
                        onChoose={(chosen, given) => {
                            setPatient(chosen);
                            setReason(given);
                            setAsksReason(false);
                            setEncounter('');
                        }}
                        onContinue={() => setStep(picker.needsEncounter ? 'encounter' : 'allow')}
                        cancel={deny}
                    />
                </>
            ) : step === 'encounter' ? (
                <>
                    <Head title={t.picker.encounterTitle} />
                    <EncounterStep
                        challenge={consent.challenge}
                        app={consent.app.name}
                        patient={patientId}
                        banner={banner}
                        chosen={encounter}
                        onChoose={setEncounter}
                        onContinue={(chosen) => {
                            setEncounter(chosen);
                            setStep('allow');
                        }}
                    />
                </>
            ) : (
                <Decision
                    consent={consent}
                    banner={banner}
                    deny={deny}
                    chosen={{ patient: patientId, encounter, purpose, reason }}
                    asksReason={asksReason}
                    onReason={setReason}
                    onAsked={setAsksReason}
                />
            )}
        </AuthLayout>
    );
}

/** The decision itself: the scopes, how long the access lasts, remember, Deny and Allow. */
function Decision({
    consent,
    banner,
    deny,
    chosen,
    asksReason,
    onReason,
    onAsked,
}: Readonly<{
    consent: ConsentProps;
    banner: ReactNode;
    deny: ReactNode;
    chosen: { patient: string; encounter: string; purpose: string; reason: string };
    asksReason: boolean;
    onReason: (reason: string) => void;
    onAsked: (asks: boolean) => void;
}>) {
    const messages = useConsoleMessages();
    const t = messages.consent;
    // What a representative allows is somebody's record, which need not be their own.
    const about = consent.representative ? messages.picker.represent : t;
    const organisation = usePage().props.site?.organisation ?? '';
    // A remembered consent the request still asks about starts from what it kept (13.6 item 6).
    const [off, setOff] = useState<ReadonlySet<string>>(
        () =>
            new Set(
                consent.remembered
                    ? consent.scopes
                          .map((scope) => scope.scope)
                          .filter((scope) => !consent.rememberedScopes.includes(scope))
                    : [],
            ),
    );
    const [remember, setRemember] = useState(consent.rememberAllowed);
    // The boxes and the switch sit outside the Allow form, owned by it through `form`, so a browser
    // without script posts what the person left ticked.
    const allowForm = useId();
    const accessTitle = useId();
    const app = consent.app;
    const kept = consent.asksConsent ? consent.scopes.filter((scope) => !off.has(scope.scope)) : [];
    const title = consent.representative ? messages.picker.represent.allow(app.name) : t.title(app.name);
    const signedIn = [consent.person ? t.signedInAs(consent.person) : '', organisation].filter(Boolean).join(' · ');
    const allow =
        !consent.asksConsent || kept.length === consent.scopes.length
            ? t.allow
            : t.allowSome(kept.length, consent.scopes.length);
    const flip = (scope: string, checked: boolean) =>
        setOff((now) => {
            const next = new Set(now);
            if (checked) next.delete(scope);
            else next.add(scope);
            return next;
        });
    return (
        <>
            <Head title={title} />
            <div className="flex items-start gap-3">
                <AppMark app={app} />
                <div className="flex min-w-0 flex-col gap-1">
                    <h1 className="text-xl font-semibold">{title}</h1>
                    {signedIn ? <p className="text-sm text-muted-foreground">{signedIn}</p> : null}
                </div>
            </div>
            <Notice />
            {app.registeredByAdmin ? null : (
                <NoticeBand lead={t.registeredItself(app.name)}>{t.registeredItselfLine}</NoticeBand>
            )}
            {banner}
            {asksReason ? <ReasonField value={chosen.reason} onChange={onReason} /> : null}
            {consent.ownRecordMerged ? (
                <NoticeBand lead={t.ownRecordMerged(app.name)}>{t.ownRecordMergedLine}</NoticeBand>
            ) : null}
            {consent.fhirUserUnknown ? (
                <p className="text-sm text-muted-foreground">{t.fhirUserUnknown(app.name)}</p>
            ) : null}
            {consent.asksConsent && consent.scopes.length > 0 ? (
                <FieldSet>
                    <FieldLegend variant="label">{about.access}</FieldLegend>
                    <FieldDescription>{t.untick}</FieldDescription>
                    <FieldGroup className="gap-3">
                        {consent.scopes.map((scope, index) => (
                            <Field key={scope.scope} orientation="horizontal">
                                <Checkbox
                                    id={`scope-${index}`}
                                    name="scope[]"
                                    value={scope.scope}
                                    form={allowForm}
                                    aria-labelledby={`scope-${index}-label`}
                                    checked={!off.has(scope.scope)}
                                    onCheckedChange={(checked) => flip(scope.scope, checked)}
                                />
                                <FieldContent>
                                    <FieldLabel
                                        id={`scope-${index}-label`}
                                        htmlFor={`scope-${index}`}
                                        className="font-normal"
                                    >
                                        {scope.words}
                                    </FieldLabel>
                                </FieldContent>
                                {scope.operations.length > 0 ? (
                                    <span className="shrink-0 text-right text-sm text-muted-foreground">
                                        {t.operations(scope.operations)}
                                    </span>
                                ) : null}
                            </Field>
                        ))}
                    </FieldGroup>
                </FieldSet>
            ) : null}
            {!consent.asksConsent && consent.scopes.length > 0 ? (
                <section aria-labelledby={accessTitle} className="flex flex-col gap-2 text-sm">
                    <h2 id={accessTitle} className="font-medium">
                        {about.access}
                    </h2>
                    {consent.basis ? (
                        <p className="text-muted-foreground">{t.notAsked[consent.basis](app.name)}</p>
                    ) : null}
                    <ScopeList scopes={consent.scopes} />
                </section>
            ) : null}
            {consent.lasting === 'token' ? null : (
                <div className="flex items-start gap-3 text-sm">
                    <ClockIcon aria-hidden className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                    <div className="flex flex-col">
                        <span>{t.lasting[consent.lasting].title}</span>
                        <span className="text-muted-foreground">{t.lasting[consent.lasting].line(app.name)}</span>
                    </div>
                </div>
            )}
            {consent.fixed.length > 0 ? (
                <Collapsible>
                    <CollapsibleTrigger className="group flex w-full items-center justify-between gap-2 text-left text-sm font-medium">
                        {t.alwaysShared(app.name)}
                        <ChevronDownIcon
                            aria-hidden
                            className="size-4 shrink-0 transition-transform group-data-[panel-open]:rotate-180"
                        />
                    </CollapsibleTrigger>
                    <CollapsibleContent>
                        <ul className="mt-2 flex list-disc flex-col gap-1 pl-5 text-sm text-muted-foreground">
                            {consent.fixed.map((scope) => (
                                <li key={scope.scope}>
                                    {scope.words} <span className="font-mono text-xs">({scope.scope})</span>
                                </li>
                            ))}
                        </ul>
                    </CollapsibleContent>
                </Collapsible>
            ) : null}
            {consent.asksConsent && consent.rememberAllowed ? (
                <Field orientation="horizontal">
                    <Switch
                        id="remember"
                        name="remember"
                        value="1"
                        form={allowForm}
                        aria-labelledby="remember-label"
                        checked={remember}
                        onCheckedChange={setRemember}
                    />
                    <FieldContent>
                        <FieldLabel id="remember-label" htmlFor="remember" className="font-normal">
                            {t.remember(app.name)}
                        </FieldLabel>
                        <FieldDescription>{t.withdraw}</FieldDescription>
                    </FieldContent>
                </Field>
            ) : null}
            {consent.consentText ? <p className="text-sm text-muted-foreground">{consent.consentText}</p> : null}
            <div className="sticky bottom-0 -mx-6 flex flex-col-reverse gap-3 border-t bg-card px-6 pt-4 sm:static sm:mx-0 sm:flex-row sm:justify-end sm:border-0 sm:px-0 sm:pt-0">
                {deny}
                <Form
                    id={allowForm}
                    action="/interaction/consent"
                    method="post"
                    onSuccess={(page) => onAsked(page.props.notice === 'reasonRequired')}
                >
                    {({ processing }) => (
                        <>
                            <CsrfField />
                            <input type="hidden" name="challenge" value={consent.challenge} />
                            <input type="hidden" name="decision" value="accept" />
                            {consent.asksConsent ? <input type="hidden" name="decides" value="1" /> : null}
                            {chosen.patient ? <input type="hidden" name="patient" value={chosen.patient} /> : null}
                            {chosen.encounter ? (
                                <input type="hidden" name="encounter" value={chosen.encounter} />
                            ) : null}
                            {chosen.purpose ? <input type="hidden" name="purpose" value={chosen.purpose} /> : null}
                            {chosen.reason.trim() ? (
                                <input type="hidden" name="reason" value={chosen.reason.trim()} />
                            ) : null}
                            <Button
                                type="submit"
                                className="w-full"
                                disabled={processing || (asksReason && !stated(chosen.reason))}
                            >
                                {allow}
                            </Button>
                        </>
                    )}
                </Form>
            </div>
            <AppLinks app={app} />
        </>
    );
}
