// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** One setting FerroSMART runs on, as GET /admin/settings answers it. */
export type SettingRead = {
    key: string;
    value: string | number | boolean | string[] | null;
    source: 'default' | 'file' | 'environment' | 'set';
};
