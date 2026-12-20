// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import type { Fault, Level } from '@/types/global';

/** The words of a fault's page: its title for the app it names, and one line. */
type FaultWords = { title: (app: string) => string; line: string };

/** The console's own words in English; the frame's words come from `@ferrohealth/ui`. */
export const en = {
    product: 'FerroSMART',
    signIn: {
        title: (app: string) => `Sign in to ${app}`,
        titleNoApp: 'Sign in',
        line: 'Choose the account you use for this app.',
        legend: 'Account',
        wallet: 'Your European Digital Identity Wallet on this device',
        continue: 'Continue',
        hint: 'You sign in at your own organisation. This server never sees your password.',
        logged: 'Every sign-in is logged.',
        registeredBy: (app: string, organisation: string) => `${app} is registered by ${organisation}.`,
        registeredBySelf: (app: string) => `${app} registered itself.`,
    },
    wallet: {
        title: 'Sign in with your EUDI Wallet',
        line: (app: string | null) =>
            app
                ? `Share your person identification data from your wallet to sign in to ${app}.`
                : 'Share your person identification data from your wallet.',
        stepOpen: 'Open your wallet app on this device.',
        stepCheck: 'Check what is asked.',
        stepShare: 'Share it. Your wallet brings you back here.',
        asked: 'Your wallet is asked for',
        claims: {
            family_name: 'Family name',
            given_name: 'Given name',
            birthdate: 'Birth date',
            birth_date: 'Birth date',
            personal_administrative_number: 'Personal identifier',
            issuing_country: 'Issuing country',
        } as Record<string, string>,
        open: 'Open wallet on this device',
        waiting: (until: string) => `Waiting for your wallet until ${until}`,
        presentedTitle: 'Your wallet shared your data',
        presentedLine: 'Your sign-in goes on in the window your wallet opened. You can close this one.',
        checked: "The wallet's signature and the issuer's trust list are checked before you are signed in.",
    },
    consent: {
        title: (app: string) => `Allow ${app} to use your data?`,
        signedInAs: (person: string) => `Signed in as ${person}`,
        fhirUserUnknown: (app: string) =>
            `${app} asks who you are as a FHIR resource, and your account is linked to no single record here, so it is not told. Ask the administrator of your account to link it.`,
        access: 'Access to your data',
        untick: 'Untick what you do not want to give.',
        operations: (operations: string[]) => operations.join(', '),
        lasting: {
            online: {
                title: 'Works while you are signed in',
                line: (app: string) => `${app} can keep using this access until you sign out.`,
            },
            offline: {
                title: 'Keeps working after you sign out',
                line: (app: string) => `${app} can keep using this access until you withdraw it under Connected apps.`,
            },
        },
        alwaysShared: (app: string) => `Always shared when you sign in to ${app}`,
        remember: (app: string) => `Remember this choice for ${app}`,
        withdraw: 'You can withdraw it under Connected apps.',
        allow: 'Allow',
        allowSome: (kept: number, offered: number) => `Allow ${kept} of ${offered}`,
        deny: 'Deny',
        logged: 'Every access is logged in the audit trail.',
    },
    manage: {
        title: 'Connected apps',
        line: 'These apps can reach your data. Disconnect one and its access ends at once.',
        none: 'No app keeps access to your data.',
        connected: 'Connected now',
        remembered: 'Remembered',
        notes: {
            offline: 'Stays connected after you sign out, until you disconnect it.',
            online: 'Stays connected while you are signed in.',
            remembered: 'Your choice is remembered, so it does not ask again.',
            organisation:
                'Your organisation registered this app for its staff. Disconnect ends its access now; it works again the next time you sign in to it.',
            firstParty:
                "Your organisation's own app. Disconnect ends its access now; it works again the next time you sign in to it.",
        },
        disconnect: 'Disconnect',
        disconnectTitle: (app: string) => `Disconnect ${app}?`,
        disconnectLine: 'Its access to your data ends now, on every device, and your remembered choice is withdrawn.',
        cancel: 'Cancel',
        recent: 'Patients you chose lately',
        recentLine: (count: number) =>
            count === 1
                ? 'The patient picker keeps 1 patient to offer again.'
                : `The patient picker keeps ${count} patients to offer again.`,
        recentNone: 'The patient picker keeps no patients to offer again.',
        forget: 'Forget them',
        subject: 'Your identifier at this server',
        subjectLine: 'An administrator may ask for it to link you to your records.',
        copy: 'Copy identifier',
        done: 'Done',
        doneTitle: 'Your choices are saved',
        doneLine: 'You can close this window.',
        logged: 'Every change is logged in the audit trail.',
    },
    picker: {
        steps: 'Steps',
        step: { patient: 'Patient', encounter: 'Encounter', allow: 'Allow' },
        patientTitle: 'Choose a patient',
        patientLine: (app: string) => `${app} works with one patient. You see only the patients you may see.`,
        purpose: 'Purpose of use',
        ways: 'Find a patient',
        search: 'Search',
        recent: 'Chosen lately',
        assigned: 'Assigned to you',
        recentLine: 'Patients you chose lately',
        assignedLine: 'Patients on your care team',
        name: 'Name',
        identifier: 'Identifier',
        found: (count: number) => (count === 1 ? '1 patient found' : `${count} patients found`),
        noneFound: 'No patient you may see matches this search.',
        patients: 'Patients found',
        identifierOf: (patient: string) => `Identifier of ${patient}`,
        noName: 'Name not known',
        unknown: 'not known',
        born: (date: string) => `born ${date}`,
        created: (date: string) => `record since ${date}`,
        sex: { female: 'female', male: 'male', other: 'other', unknown: 'sex not known' } as Record<string, string>,
        continueWith: (patient: string) => `Continue with ${patient}`,
        continue: 'Continue',
        cancel: 'Cancel',
        change: 'Change',
        encounterTitle: 'Choose an encounter',
        encounterLine: (app: string) => `${app} works with one encounter of this patient.`,
        encounters: 'Encounters',
        noEncounters: 'This patient has no encounter you may see.',
        withoutEncounter: 'Continue without an encounter',
        started: (date: string) => `started ${date}`,
        searchLogged: 'Each search is logged with its purpose of use.',
        logged: "We log every access in the patient's audit trail.",
        problems: {
            refused: 'The search was refused. Check what you entered and try again.',
            unavailable: 'The search could not run. Try again in a moment.',
            purposeFirst: 'Choose the purpose of use before you search.',
            emptySearch: 'Enter a name or an identifier to search for.',
            choosePatient: 'Choose a patient to continue.',
            chooseEncounter: 'Choose an encounter, or continue without one.',
        },
    },
    stepUp: {
        title: 'Your login is not strong enough here',
        line: (app: string) => `${app} needs a stronger login than the one you used.`,
        lineNoApp: 'This page needs a stronger login than the one you used.',
        yours: 'Your login',
        needed: 'Needed',
        unknown: 'Not known',
        legend: 'Sign in again with',
        wallet: 'Your European Digital Identity Wallet on this device',
        continue: 'Continue',
        cancel: 'Cancel',
        secondStep:
            "A second step, such as a code from an authenticator app, is asked by your organisation's sign-in page.",
        eidas: 'Levels follow eIDAS.',
    },
    levels: { low: 'Low', substantial: 'Substantial', high: 'High' } as Record<Level, string>,
    appLogo: (app: string) => `Logo of ${app}`,
    appLinks: {
        label: (app: string) => `About ${app}`,
        about: (app: string) => `About ${app}`,
        policy: 'Privacy policy',
        terms: 'Terms of service',
    },
    logout: {
        title: (organisation: string) => `Log out of ${organisation}?`,
        line: 'Apps you signed in to with this login stop working until you sign in again.',
        confirm: 'Log out',
        stay: 'Stay signed in',
        asked: 'An app asked to log you out.',
        askedBy: (app: string) => `${app} asked to log you out.`,
        apps: 'Your apps',
        stops: 'Stops now',
        keeps: 'Keeps working while you are away',
        returns: 'Afterwards you go back to the app.',
    },
    signedOut: {
        title: 'You are logged out',
        line: 'Your apps stopped working on this device. You can close this window.',
        hint: 'On a shared computer, also close the browser.',
    },
    stayed: {
        title: 'You are still logged in',
        line: 'Nothing has changed. You can close this window or go back to the app.',
        hint: 'Your apps keep working on this device.',
    },
    ended: {
        title: 'This sign-in has ended',
        line: 'It took longer than 10 minutes or was already finished. Nothing was shared.',
        hint: 'Give the reference to the service desk if this keeps happening.',
    },
    unavailable: {
        title: 'FerroSMART is not available',
        unreachable: 'Your sign-in could not continue. Try again in a moment.',
        retry: 'Try again',
    },
    refused: {
        back: (app: string) => `Return to ${app}`,
        nothingShared: 'Nothing was shared with the app.',
        details: 'Details for the supplier',
        roles: (roles: string) => `A role that would: ${roles}.`,
        rolesHint: "Your roles come from your organisation's sign-in.",
        faults: {
            unknown_client: {
                title: () => 'This app is not registered here',
                line: "This server does not know the app that sent you. Ask the app's supplier.",
            },
            unknown_redirect: {
                title: () => 'This app is not registered here',
                line: "It asked to be sent back to an address this server does not know, so you are not sent back to it. Try again, or ask the app's supplier.",
            },
            lapsed: {
                title: () => 'This sign-in has ended',
                line: 'It took longer than 10 minutes or was already finished. Nothing was shared.',
            },
            other_browser: {
                title: () => 'Finish signing in where you started',
                line: 'This sign-in began in another browser or window. Go back there, or open the app again here.',
            },
            bad_request: {
                title: (app) => `${app} sent a request this server cannot read`,
                line: "Open the app again. If this keeps happening, ask the app's supplier.",
            },
            no_own_record: {
                title: () => 'No record of yours is kept here',
                line: 'This app shows your own record, and this server finds none for your login.',
            },
            assurance: {
                title: () => 'A stronger login is needed',
                line: 'This app needs a login with a higher level of assurance than the one you used. Sign in again with a stronger method.',
            },
            refused: {
                title: () => 'Your organisation did not sign you in',
                line: 'The sign-in at your organisation was refused or cancelled. Open the app again to retry.',
            },
            server_error: {
                title: () => 'Something went wrong here',
                line: 'This server could not finish your sign-in. Try again in a moment.',
            },
            no_scope: {
                title: (app) => `${app} needs a role you do not have`,
                line: 'Your account holds no role that grants what the app asks for. Ask your administrator, then open the app again.',
            },
        } satisfies Record<Fault, FaultWords> as Record<Fault, FaultWords>,
    },
    reference: 'Reference',
    time: 'Time',
    notices: {
        pageExpired: 'The page expired. Please try again.',
        choiceRefused: 'That way to sign in is not open to this app. Choose another.',
        consentRefused: 'The app cannot be given that choice. Check it and try again.',
        disconnected: 'The app is disconnected.',
        forgotten: 'Your recent patients are forgotten.',
        nothingHeld: 'That app holds nothing of yours any more.',
        changeRefused: 'That change could not be made. Try again.',
        patientRefused: 'You may not open that patient or encounter in this app. Choose another.',
    } as Record<string, string>,
    error: {
        notFound: 'This page does not exist',
        notFoundLine: 'The address may be wrong, or the page has moved.',
        failed: 'Something went wrong',
        failedLine: 'The page could not be shown. Try again in a moment.',
    },
};

/** The shape every catalog has. */
export type ConsoleMessages = typeof en;
