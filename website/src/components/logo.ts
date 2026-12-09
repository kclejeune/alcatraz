/**
 * The Alcatraz mark, drawn once for every place it appears: the header and
 * docs layout (Logo.astro), the landing page, and the social cards
 * (src/pages/og/_card.ts). A barred cell enclosure with a one-way outbound
 * gate arrow exiting to the right. Single-colour mark; each surface fills it
 * with its own colour.
 */
export const logo = {
  /** The drawing's box; callers size it by height and keep the ratio. */
  width: 100,
  height: 100,
  paths: [
    // Cell enclosure with an opening on the right wall for the one-way gate.
    "M20 12H56C62.6 12 68 17.4 68 24V34H58V24C58 22.9 57.1 22 56 22H20C18.9 22 18 22.9 18 24V76C18 77.1 18.9 78 20 78H56C57.1 78 58 77.1 58 76V66H68V76C68 82.6 62.6 88 56 88H20C13.4 88 8 82.6 8 76V24C8 17.4 13.4 12 20 12Z",
    // Interior vertical cell bars.
    "M27 20H35V80H27V20Z",
    "M43 20H51V80H43V20Z",
    // One-way outbound arrow exiting through the right gate.
    "M56 45H78L69 36L75 30L95 50L75 70L69 64L78 55H56V45Z",
  ],
};
