// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** @type {import('@ferrohealth/site').Site} */
export default {
  brand: 'ferrosmart',
  name: 'FerroSMART',
  url: 'https://ferrosmart.eu',
  mark: '/assets/brand/ferrosmart-icon.svg',
  favicon: '/assets/brand/favicon.svg',
  nav: [
    ['Documentation', '/docs/'],
    ['GitHub', 'https://github.com/FerroHEALTH/FerroSMART'],
    ['Part of FerroHEALTH', 'https://ferrohealth.eu/'],
  ],
  footer: {
    links: [
      ['info@cadasto.com', 'mailto:info@cadasto.com'],
      ['Security', 'https://ferrohealth.eu/security/'],
      ['Licence', 'https://ferrohealth.eu/licence/'],
    ],
    small:
      'HL7® and FHIR® are registered trademarks of Health Level Seven International, which does not endorse FerroSMART.',
  },
};
