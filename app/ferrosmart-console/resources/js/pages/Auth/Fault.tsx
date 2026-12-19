// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { FaultCard } from '@/components/FaultCard';
import type { Fault as FaultCode } from '@/types/global';

/** A fault FerroSMART names by its code alone, with no live request. */
export default function Fault({ fault }: Readonly<{ fault: FaultCode }>) {
    return <FaultCard fault={fault} />;
}
