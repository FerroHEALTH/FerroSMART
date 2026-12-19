// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import type { ConsoleMessages } from './en';

/** The console's own words in Dutch. */
export const nl: ConsoleMessages = {
    product: 'FerroSMART',
    signIn: {
        title: (app) => `Inloggen bij ${app}`,
        titleNoApp: 'Inloggen',
        line: 'Kies het account dat u voor deze app gebruikt.',
        legend: 'Account',
        wallet: 'Uw Europese digitale identiteitswallet, op dit apparaat of uw telefoon',
        continue: 'Doorgaan',
        hint: 'U logt in bij uw eigen organisatie. Deze server ziet uw wachtwoord nooit.',
        logged: 'Elke inlog wordt vastgelegd.',
        registeredBy: (app, organisation) => `${app} is geregistreerd door ${organisation}.`,
        registeredBySelf: (app) => `${app} heeft zichzelf geregistreerd.`,
    },
    consent: {
        title: (app) => `${app} toegang geven tot uw gegevens?`,
        signedInAs: (person) => `Ingelogd als ${person}`,
        access: 'Toegang tot uw gegevens',
        untick: 'Vink uit wat u niet wilt geven.',
        operations: (operations) => operations.join(', '),
        lasting: {
            online: {
                title: 'Werkt zolang u bent ingelogd',
                line: (app) => `${app} kan deze toegang gebruiken tot u uitlogt.`,
            },
            offline: {
                title: 'Werkt ook nadat u uitlogt',
                line: (app) => `${app} kan deze toegang gebruiken tot u die intrekt onder Verbonden apps.`,
            },
        },
        alwaysShared: (app) => `Altijd gedeeld als u inlogt bij ${app}`,
        remember: (app) => `Deze keuze onthouden voor ${app}`,
        withdraw: 'U kunt die intrekken onder Verbonden apps.',
        allow: 'Toestaan',
        allowSome: (kept, offered) => `${kept} van ${offered} toestaan`,
        deny: 'Weigeren',
        logged: 'Elke toegang wordt vastgelegd in het auditlog.',
    },
    stepUp: {
        title: 'Uw inlog is hier niet sterk genoeg',
        line: (app) => `${app} vraagt een sterkere inlog dan die u gebruikte.`,
        lineNoApp: 'Deze pagina vraagt een sterkere inlog dan die u gebruikte.',
        yours: 'Uw inlog',
        needed: 'Nodig',
        unknown: 'Niet bekend',
        legend: 'Opnieuw inloggen met',
        wallet: 'Uw Europese digitale identiteitswallet, op dit apparaat of uw telefoon',
        continue: 'Doorgaan',
        cancel: 'Annuleren',
        secondStep:
            'Een tweede stap, zoals een code uit een authenticator-app, vraagt de inlogpagina van uw organisatie.',
        eidas: 'De niveaus volgen eIDAS.',
    },
    levels: { low: 'Laag', substantial: 'Substantieel', high: 'Hoog' },
    appLogo: (app) => `Logo van ${app}`,
    appLinks: {
        label: (app) => `Over ${app}`,
        about: (app) => `Over ${app}`,
        policy: 'Privacybeleid',
        terms: 'Gebruiksvoorwaarden',
    },
    logout: {
        title: (organisation) => `Uitloggen bij ${organisation}?`,
        line: 'Apps waarbij u met deze inlog bent ingelogd, werken pas weer als u opnieuw inlogt.',
        confirm: 'Uitloggen',
        stay: 'Ingelogd blijven',
        asked: 'Een app vroeg om u uit te loggen.',
        returns: 'Daarna gaat u terug naar de app.',
    },
    signedOut: {
        title: 'U bent uitgelogd',
        line: 'Uw apps werken niet meer op dit apparaat. U kunt dit venster sluiten.',
        hint: 'Sluit op een gedeelde computer ook de browser.',
    },
    ended: {
        title: 'Deze inlog is afgelopen',
        line: 'Het duurde langer dan 10 minuten of was al afgerond. Er is niets gedeeld.',
        hint: 'Geef de referentie aan de servicedesk als dit vaker gebeurt.',
    },
    unavailable: {
        title: 'FerroSMART is niet bereikbaar',
        unreachable: 'Uw inlog kon niet verder. Probeer het zo opnieuw.',
        notYet: 'Deze stap van uw inlog kan hier niet worden getoond.',
        retry: 'Opnieuw proberen',
    },
    refused: {
        back: (app) => `Terug naar ${app}`,
        nothingShared: 'Er is niets met de app gedeeld.',
        details: 'Details voor de leverancier',
        roles: (roles) => `Een rol die dat wel geeft: ${roles}.`,
        rolesHint: 'Uw rollen komen uit de inlog van uw organisatie.',
        faults: {
            unknown_client: {
                title: () => 'Deze app is hier niet geregistreerd',
                line: 'Deze server kent de app die u stuurde niet. Vraag het de leverancier van de app.',
            },
            unknown_redirect: {
                title: () => 'Deze app is hier niet geregistreerd',
                line: 'De app vroeg om terug te sturen naar een adres dat deze server niet kent, dus u wordt daar niet heen gestuurd. Probeer het opnieuw of vraag het de leverancier van de app.',
            },
            lapsed: {
                title: () => 'Deze inlog is afgelopen',
                line: 'Het duurde langer dan 10 minuten of was al afgerond. Er is niets gedeeld.',
            },
            other_browser: {
                title: () => 'Rond het inloggen af waar u begon',
                line: 'Deze inlog begon in een andere browser of een ander venster. Ga daarheen terug, of open de app hier opnieuw.',
            },
            bad_request: {
                title: (app) => `${app} stuurde een verzoek dat deze server niet kan lezen`,
                line: 'Open de app opnieuw. Vraag het de leverancier van de app als dit vaker gebeurt.',
            },
            no_own_record: {
                title: () => 'Hier staat geen dossier van u',
                line: 'Deze app toont uw eigen dossier, en deze server vindt er geen bij uw inlog.',
            },
            assurance: {
                title: () => 'Een sterkere inlog is nodig',
                line: 'Deze app vraagt een inlog met een hoger betrouwbaarheidsniveau dan u gebruikte. Log opnieuw in met een sterkere methode.',
            },
            refused: {
                title: () => 'Uw organisatie heeft u niet ingelogd',
                line: 'De inlog bij uw organisatie werd geweigerd of afgebroken. Open de app opnieuw om het nog eens te proberen.',
            },
            server_error: {
                title: () => 'Hier ging iets mis',
                line: 'Deze server kon uw inlog niet afronden. Probeer het zo opnieuw.',
            },
            no_scope: {
                title: (app) => `${app} vraagt een rol die u niet heeft`,
                line: 'Uw account heeft geen rol die geeft wat de app vraagt. Vraag het uw beheerder en open de app daarna opnieuw.',
            },
        },
    },
    reference: 'Referentie',
    time: 'Tijd',
    notices: {
        pageExpired: 'De pagina is verlopen. Probeer het opnieuw.',
        choiceRefused: 'Deze manier van inloggen staat niet open voor deze app. Kies een andere.',
        consentRefused: 'Die keuze kan niet aan de app worden gegeven. Controleer die en probeer het opnieuw.',
    },
    error: {
        notFound: 'Deze pagina bestaat niet',
        notFoundLine: 'Het adres klopt misschien niet, of de pagina is verplaatst.',
        failed: 'Er ging iets mis',
        failedLine: 'De pagina kon niet worden getoond. Probeer het zo opnieuw.',
    },
};
