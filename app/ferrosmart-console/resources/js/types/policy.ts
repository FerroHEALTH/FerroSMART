// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

/** A scope in the words the consent page shows it in (`views::policy::ScopeWords`). */
export type ScopeWords = { scope: string; fixed: boolean; words: string; operations: string[] };

/** One scope FerroSMART can grant (`views::policy::ScopeRow`). */
export type ScopeRow = ScopeWords & { roles: string[]; clients: string[]; grants: number };

/** One configured role (`views::policy::RoleRow`). */
export type RoleRow = { role: string; scopes: string[]; people: number };

/** Where an identity provider carries roles and `fhirUser` (`views::policy::ProviderClaims`). */
export type ProviderClaims = { name: string; label: string; roleClaims: string[]; fhirUserClaim: string | null };
