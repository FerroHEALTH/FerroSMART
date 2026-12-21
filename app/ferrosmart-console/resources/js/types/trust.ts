// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** One document of a provider as FerroSMART last read it (`views::trust::DocumentShown`). */
export type DocumentShown = {
    document: string;
    readAt: string;
    ok: boolean;
    lastGoodReadAt: string | null;
    certificatesEnd: string | null;
    validUntil: string | null;
};

/** An identity provider (`views::trust::ProviderShown`). */
export type ProviderShown = {
    name: string;
    label: string;
    protocol: string;
    issuer: string;
    ok: boolean;
    certificatesEnd: string | null;
    validUntil: string | null;
    clients: string[];
    documents: DocumentShown[];
    roleClaims: string[];
    fhirUserClaim: string | null;
};

/** A signing key and where it stands in its rotation (`views::trust::KeyShown`). */
export type KeyShown = {
    state: string;
    alg: string | null;
    kid: string | null;
    kty: string | null;
    bits: number | null;
    curve: string | null;
    publishedAt: string | null;
    activeAt: string | null;
    retiringAt: string | null;
    signsUntil: string | null;
    signsFrom: string | null;
    retiresAt: string | null;
};

/** The rotation, in seconds (`views::trust::Rotation`). */
export type Rotation = { period: number; retirement: number };
