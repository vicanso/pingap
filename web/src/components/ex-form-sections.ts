import type { ExFormItem } from "@/components/ex-form";

/**
 * Stable-sorts `items` into `order` so each section renders as one block, and
 * returns a `defaultShow` covering `defaultSections`.
 *
 * Sorting instead of reordering the literals keeps every field where its author
 * put it inside its group, and lets conditionally pushed fields join the right
 * section without splicing. Deriving `defaultShow` matters because ExForm cuts
 * the list at a raw index — a hardcoded number silently starts slicing a
 * section in half as soon as any field is added.
 */
export function sortIntoSections(
  items: ExFormItem[],
  order: string[],
  defaultSections: string[],
): number {
  const rank = (section: string | undefined) => {
    const idx = order.indexOf(section ?? "");
    return idx === -1 ? order.length : idx;
  };
  const sorted = [...items].sort((a, b) => rank(a.section) - rank(b.section));
  items.splice(0, items.length, ...sorted);
  return sorted.filter((item) => defaultSections.includes(item.section ?? ""))
    .length;
}
