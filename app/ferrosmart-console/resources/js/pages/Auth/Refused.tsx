// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { FaultCard } from '@/components/FaultCard';
import type { App, Fault } from '@/types/global';

/** A fault of a live authorization request (`views::Refused`). */
export type RefusedProps = { fault: Fault; app: App; roles: string[]; back: string | null };

/** The page of an `error` challenge: the fault, the app, and the way back to it when FerroSMART gives one. */
export default function Refused({ refused }: Readonly<{ refused: RefusedProps }>) {
    return <FaultCard fault={refused.fault} app={refused.app} roles={refused.roles} back={refused.back} />;
}
