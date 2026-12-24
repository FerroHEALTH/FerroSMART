// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import {
  answer,
  arrow,
  box,
  code,
  day,
  does,
  doors,
  drawing,
  facts,
  figures,
  heading,
  label,
  main,
  note,
  opening,
  say,
  section,
  stands,
  table,
  text,
  verdict,
} from '@ferrohealth/site';

import { release } from '../release.js';

const GH = 'https://github.com/FerroHEALTH/FerroSMART';
const lead =
  'FerroSMART is an authorization server for health apps. People sign in where they do today, say what an app may use, and the app gets that.';

const picture = drawing(
  'ferrosmart',
  'An app asks for a patient’s test results, medicines and notes. The patient or the hospital allows the results and the medicines and refuses the notes. The app gets only what was allowed, until they end it.',
  [
    box(label('An app asks') + main('May I see this record?')),
    arrow,
    box(
      label('The patient or the hospital says') +
        answer('<b>Test results</b>', verdict(true)) +
        answer('<b>Medicines</b>', verdict(true)) +
        answer('<b>Notes</b>', verdict(false)),
      { own: true, share: 2 },
    ),
    arrow,
    box(
      label('The app sees') + main('Results and medicines') + '<p>until the patient or the hospital ends it</p>',
    ),
  ],
);

// The badges CI writes into this repository, with the label in plain words; its version stays the badge's.
const tests = [
  ['pid-rulebook', /^EUDI PID Rulebook (.+)$/, 'Attributes of the identity wallet, PID Rulebook $1', 'conformance/pid-attributes.tsv'],
  ['openid4vp', /^OpenID4VP (.+) negative tests$/, 'Faulty wallet answers refused, OpenID4VP $1', 'app/ferrosmart/oidf/expected.tsv'],
  ['smart-app-launch', /^(SMART App Launch .+)$/, '$1, Inferno test kit', 'app/ferrosmart/inferno/smart_stu2_2_expected.json'],
];
const measured = async (badge) =>
  figures(
    await Promise.all(
      tests.map(async ([name, form, words, record]) => {
        const { label: said, message } = await badge(name);
        if (!form.test(said)) throw new Error(`the badge ${name} is called ${said}, which this page has no words for`);
        return [said.replace(form, words), message, `${GH}/blob/main/${record}`];
      }),
    ),
  );

const upstream = (name, anchor) => `<a href="/docs/install/upstream.html#${anchor}">${name}</a>`;
const signIn = table({
  label: 'Sign-in systems',
  wide: true,
  head: [
    '',
    upstream('Keycloak', 'keycloak'),
    upstream('ZITADEL', 'zitadel'),
    upstream('Microsoft Entra ID', 'microsoft-entra-id'),
    upstream('Okta', 'okta'),
  ],
  rows: [
    ['Sign-in', 'the realm’s login form', 'the Login v2 UI', 'one tenant’s sign-in', 'the org’s sign-in'],
    [
      'How FerroSMART proves itself',
      '<code>private_key_jwt</code>, Signed JWT read from FerroSMART’s key set',
      '<code>private_key_jwt</code>, with a key ZITADEL generates',
      '<code>private_key_jwt</code>, a certificate credential',
      '<code>private_key_jwt</code>, a public key on the integration',
    ],
    [
      'Who the person is',
      'a user attribute mapper',
      'an Actions v2 target, from user metadata',
      'a directory extension attribute',
      'a custom claim',
    ],
    ['Roles', 'a realm role mapper', 'the project role claim', 'app roles', 'a groups claim filtered to the role groups'],
    [
      'Tested by',
      'a launch in CI and the compose quickstart',
      'a launch in CI through a compose overlay',
      'not tried with a live tenant; written from its documentation, with a test against a stand-in',
      'not tried with a live tenant; written from its documentation, with a test against a stand-in',
    ],
  ],
});

const covers = (safe, uses) =>
  facts([
    [
      'Apps',
      'SMART App Launch 2.2 with PKCE (<code>S256</code>), started by the person or by the record system. The app’s token says which patient and which visit.',
      [['Launch an app', '/docs/integrate/flows.html']],
    ],
    [
      'From the record system',
      'It registers the launch at <code>POST /launch</code>, or signs it. A launch can be used once, by that app and for that server.',
      [['EHR launch', '/docs/integrate/ehr-launch.html']],
    ],
    [
      'Consent',
      'A page where the person allows or refuses each part, and a list to choose the patient. The app gets what was allowed.',
      [['Consent rules', '/docs/configure/consent.html']],
    ],
    [
      'Systems',
      'Backend Services: a system signs with its own key (RS384, ES384 or ML-DSA) and gets access for five minutes.',
      [['Backend Services', '/docs/integrate/flows.html#backend-services']],
    ],
    [
      'Ending access',
      'For most apps a refresh token changes at every use, and using an old one again ends the access. A server can ask whether a token still holds (RFC 7662). An app can end it (RFC 7009), and a person can on the page with their apps.',
      [['Refresh and revocation', '/docs/integrate/flows.html#refresh-introspection-and-revocation']],
    ],
    [
      'Wallet',
      'A person can sign in with their European identity wallet, over OpenID4VP, as an SD-JWT VC or an mdoc. The portrait is never asked for.',
      [['The wallet', '/docs/explanation/eudi-wallet.html']],
    ],
    [
      'Audit log',
      'Every sign-in and token request as a FHIR AuditEvent, stored together with the token. Read it back by person and time, or have it sent to your own log.',
      [['Audit', '/docs/operate/audit.html']],
    ],
    [
      'Keys',
      'Tokens are signed (RFC 9068). A new key is published before it signs, and an old one stays published after.',
      [['Rotating keys', '/docs/operate/keys.html']],
    ],
    [
      'Not in FerroSMART',
      'No login page of its own, no passwords and no clinical data.',
      [['What FerroSMART is', '/docs/evaluate/what-ferrosmart-is.html']],
    ],
    [
      'Encryption',
      `Counted as safe against quantum computers: ${safe} of the ${uses} uses that a standard covers. The list says how each use is counted.`,
      [['Every use', `${GH}/blob/main/docs/post-quantum.md`]],
    ],
  ]);

const command = `curl -fsSLO \\
${GH}/releases/latest/download/compose.yaml
docker compose run --rm setup
docker compose up`;

const ways = facts([
  ['Docker Compose', 'The command above, with PostgreSQL and the console.', [['Quickstart', '/docs/install/quickstart.html']]],
  [
    'Images',
    '<code>ghcr.io/ferrohealth/ferrosmart</code> and <code>ferrosmart-console</code>, for amd64 and arm64.',
    [['The image', '/docs/install/image.html']],
  ],
  ['It needs', 'PostgreSQL, and your own sign-in system.', [['Configuration', '/docs/configure/configuration.html']]],
  [
    'For your own server',
    'The crate <code>ferrohealth-smart</code> checks the tokens in a Rust server: <code>cargo add ferrohealth-smart -F axum</code>. Any other server follows the published standard.',
    [['A server behind FerroSMART', '/docs/integrate/resource-server.html']],
  ],
]);

const documentation = doors([
  {
    title: 'Evaluate',
    about: 'Does it fit?',
    links: [
      ['What FerroSMART is', '/docs/evaluate/what-ferrosmart-is.html'],
      ['Conformance', '/docs/evaluate/conformance.html'],
      ['Licensing', '/docs/evaluate/licensing.html'],
    ],
  },
  {
    title: 'Install',
    about: 'How do I run it?',
    links: [
      ['Quickstart', '/docs/install/quickstart.html'],
      ['The image', '/docs/install/image.html'],
      ['Sign-in systems', '/docs/install/upstream.html'],
    ],
  },
  {
    title: 'Integrate',
    about: 'How do apps and servers use it?',
    links: [
      ['Configuration', '/docs/configure/configuration.html'],
      ['Clients and roles', '/docs/configure/clients.html'],
      ['Your own server', '/docs/integrate/resource-server.html'],
      ['SMART App Launch', 'https://hl7.org/fhir/smart-app-launch/'],
    ],
  },
  {
    title: 'Operate',
    about: 'What does running it take?',
    links: [
      ['Operations', '/docs/operate/operations.html'],
      ['Security', '/docs/operate/security.html'],
      ['Changelog', '/docs/changelog.html'],
    ],
  },
  {
    title: 'Project',
    links: [
      ['Releases', `${GH}/releases`],
      ['Roadmap', `${GH}/milestones`],
      ['Issues', `${GH}/issues`],
      ['Security policy', `${GH}/security/policy`],
    ],
  },
]);

/** @type {import('@ferrohealth/site').PageModule['default']} */
export default async ({ record }) => {
  const badge = (name) => record(`../../conformance/badges/${name}.json`);
  const [, safe, uses] = (await badge('post-quantum')).message.match(/^(\d+)\/(\d+)$/) ?? [];
  if (!uses) throw new Error('the post-quantum badge is no count of uses');
  const { version, published } = await release();
  return {
    title: 'FerroSMART: health apps see what they were allowed to see',
    description: lead,
    data: {
      '@context': 'https://schema.org',
      '@type': 'SoftwareSourceCode',
      name: 'FerroSMART',
      description: lead,
      codeRepository: GH,
      programmingLanguage: 'Rust',
      license: `${GH}/blob/main/LICENSE`,
      applicationCategory: 'HealthApplication',
      runtimePlatform: 'Linux',
    },
    main: [
      opening({
        title: 'Health apps see what they were allowed to see',
        lead,
        actions: [
          ['Run it', '#run'],
          ['Read the documentation', '/docs/'],
        ],
        picture,
      }),
      section({
        title: 'What it does',
        id: 'does',
        body: does([
          [
            'Keeps your sign-in',
            'It works with Keycloak, ZITADEL or a European identity wallet. The setups for Microsoft Entra ID and Okta are written from their documentation, not tried with a live tenant. It keeps no passwords.',
          ],
          ['Can be undone', 'People see which apps they allowed and can end each one.'],
          [
            'Opens an app at the right patient',
            'The record system starts the app, and the app knows which patient is on the screen.',
          ],
          [
            'Lets systems in as well',
            'A registered system proves itself with its own key and gets access for five minutes.',
          ],
          ['Writes it down', 'Every sign-in and every access given goes into an audit log.'],
        ]),
      }),
      section({
        title: 'Measured',
        id: 'measured',
        body:
          text(
            'Two public tests, run on FerroSMART: the Inferno test kit for SMART App Launch, and the OpenID Foundation’s for the European identity wallet. We check the attributes of that wallet ourselves.',
          ) +
          (await measured(badge)) +
          note(
            'Self-tested; each figure links to its record. <a href="/docs/evaluate/conformance.html">How it is tested, and what is left out</a>.',
          ),
      }),
      section({
        title: 'What it covers',
        id: 'covers',
        body:
          heading('Sign-in systems', 'sign-in') +
          signIn +
          note(
            'Another OpenID Connect or SAML 2.0 provider can be set up too. “Who the person is” is the <code>fhirUser</code> of SMART.',
          ) +
          heading('What it does for apps and servers') +
          covers(safe, uses),
      }),
      section({
        title: 'Standards it speaks',
        id: 'standards',
        body: text(
          'SMART App Launch 2.2, OAuth 2.0 and OpenID Connect. It gives access to HL7 FHIR and openEHR servers.',
        ),
      }),
      section({
        title: 'Run it',
        id: 'run',
        body:
          text('With Docker, on your own machine:') +
          code(command) +
          note(
            'Between the two, make the five secret files it reads. The <a href="/docs/install/quickstart.html">quickstart</a> has the commands. These commands start it. Before anyone can sign in, you connect your <a href="/docs/install/upstream.html">sign-in system</a>.',
          ) +
          heading('Other ways') +
          ways,
      }),
      section({
        title: 'In the family',
        id: 'family',
        body:
          text('The other six products check the access FerroSMART gives. Your own servers can do the same.') +
          text('<a href="https://ferrohealth.eu/">All seven products on ferrohealth.eu</a>'),
      }),
      section({ title: 'Documentation', id: 'documentation', body: documentation }),
      section({
        title: 'Where it stands',
        id: 'status',
        deep: true,
        body:
          say(`Release ${version}, <span class="whole">${day(published)}</span>.`) +
          stands([
            'FerroSMART is not certified and has no CE marking. The test results we publish are our own.',
            'Free to test, and free for non-commercial use. A hospital that runs it for its patients, or a company in its business, needs a <a href="https://ferrohealth.eu/licence/">commercial licence</a>.',
          ]),
      }),
    ].join('\n'),
  };
};
