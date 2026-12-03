/**
 * Strict ISO-8601 UTC timestamps for ROOTLINE passports and verifier data.
 *
 * P0 fix (invalid expiration dates): `Date.parse` returns NaN for an
 * invalid date, and every NaN comparison is false, so a malformed expiry
 * or issuedAt used to slip past the checks in src/passport/issue.ts and
 * src/engine/verify.ts. Every date that gates authority must therefore
 * go through this module: only an explicitly accepted format parses, and
 * anything else is a hard failure at the call site, never a silent pass.
 *
 * Accepted format: `YYYY-MM-DDTHH:MM:SS[.fraction]Z` — a full UTC
 * timestamp with the `Z` designator. Date-only strings, missing `Z`,
 * numeric offsets, and impossible calendar dates (month 13, 30 February)
 * are all rejected. The component round-trip check catches the dates
 * `Date.parse` would silently normalise.
 */
const ISO_8601_UTC_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?Z$/;

/**
 * Parse a strict ISO-8601 UTC timestamp to epoch milliseconds.
 * Returns null for anything that is not an explicitly accepted timestamp
 * or not a real calendar date. Never returns NaN.
 */
export function parseStrictIso8601Utc(value: unknown): number | null {
  if (typeof value !== 'string') return null;
  const match = ISO_8601_UTC_RE.exec(value);
  if (match === null) return null;
  const [, year, month, day, hour, minute, second] = match;
  const ms = Date.UTC(
    Number(year),
    Number(month) - 1,
    Number(day),
    Number(hour),
    Number(minute),
    Number(second),
    0,
  );
  // Round-trip the components: Date.UTC normalises out-of-range fields
  // (e.g. 30 February becomes 2 March), so a mismatch means the input
  // was not a real calendar date.
  const date = new Date(ms);
  if (
    date.getUTCFullYear() !== Number(year) ||
    date.getUTCMonth() !== Number(month) - 1 ||
    date.getUTCDate() !== Number(day) ||
    date.getUTCHours() !== Number(hour) ||
    date.getUTCMinutes() !== Number(minute) ||
    date.getUTCSeconds() !== Number(second)
  ) {
    return null;
  }
  // Fractional seconds do not change the whole-second value used for
  // expiry comparisons; they are accepted but truncated here.
  return ms;
}

/** True only for a string that parses as a strict ISO-8601 UTC timestamp. */
export function isStrictIso8601Utc(value: unknown): boolean {
  return parseStrictIso8601Utc(value) !== null;
}
