// SPDX-FileCopyrightText: Cadasto B.V.
// SPDX-License-Identifier: BUSL-1.1

import { ProductMark, familyProducts, type FamilyProduct, type ShellProduct } from '@ferrohealth/ui';

import type { Sibling } from '@/types/global';

/** Whether `id` names a product of the family, whose mark the library draws. */
function isFamily(id: string): id is FamilyProduct {
    return (familyProducts as readonly string[]).includes(id);
}

/** FerroSMART as the shell names it. */
export const product: ShellProduct = {
    id: 'ferrosmart',
    name: 'FerroSMART',
    logo: <ProductMark product="ferrosmart" />,
    href: '/',
};

/** The products the site runs, FerroSMART first, for the switcher. */
export function siblings(products: readonly Sibling[]): ShellProduct[] {
    return [
        product,
        ...products
            .filter((sibling) => sibling.id !== product.id)
            .map((sibling) => ({
                id: sibling.id,
                name: sibling.name,
                logo: isFamily(sibling.id) ? <ProductMark product={sibling.id} /> : null,
                href: sibling.url,
            })),
    ];
}
