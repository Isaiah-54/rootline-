/**
 * Money arithmetic for spend limits (P0 spending bypass fix).
 *
 * CCD has 6 decimal places, so 1 CCD is 1,000,000 microCCD. Financial
 * comparisons must be done in integer microCCD, never in floating-point
 * CCD: `0.1 + 0.2 !== 0.3` in binary floating point, and a limit check
 * written in floats can admit a spend a hair over the cap (or reject a
 * legitimate one). Every amount and every limit is converted to integer
 * microCCD exactly once, at the boundary, and rejected if it cannot be
 * represented exactly.
 */

/** MicroCCD per CCD. */
export const MICROCCD_PER_CCD = 1_000_000;

/**
 * Convert a CCD amount to integer microCCD. Returns null when the value
 * is not a finite number, or when it cannot be represented exactly in
 * whole microCCD (sub-microCCD precision, e.g. 0.0000001 CCD).
 */
export function ccdToMicroCcd(amount: unknown): bigint | null {
  if (typeof amount !== 'number' || !Number.isFinite(amount)) return null;
  const micro = amount * MICROCCD_PER_CCD;
  if (!Number.isInteger(micro)) return null;
  return BigInt(micro);
}

/**
 * A spend limit is valid only when it is a finite, non-negative number
 * representable exactly in whole microCCD. NaN, Infinity, negatives and
 * sub-microCCD values are all invalid: a NaN limit used to compare false
 * against every amount and let any spend through.
 */
export function isValidSpendLimit(limit: unknown): boolean {
  if (typeof limit !== 'number' || !Number.isFinite(limit) || limit < 0) return false;
  return ccdToMicroCcd(limit) !== null;
}

/** Actions that move money and therefore always require a verified amount. */
export const SPENDING_ACTIONS: readonly string[] = ['MAKE_PURCHASE', 'TRANSFER_FUNDS'];
