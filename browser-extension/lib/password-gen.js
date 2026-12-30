export const CHARSETS = {
  upper: "ABCDEFGHJKLMNPQRSTUVWXYZ",
  lower: "abcdefghijkmnopqrstuvwxyz",
  digits: "23456789",
  symbols: "!@#$%^&*-_+=?",
};

/**
 * Returns a uniformly distributed integer in `[0, maxExclusive)` using
 * `crypto.getRandomValues` with rejection sampling to eliminate modulo bias.
 */
export function randomIndex(maxExclusive, cryptoObj = globalThis.crypto) {
  if (!Number.isInteger(maxExclusive) || maxExclusive <= 0) {
    throw new RangeError("maxExclusive must be a positive integer");
  }
  const range = 0x100000000;
  const limit = Math.floor(range / maxExclusive) * maxExclusive;
  const buf = new Uint32Array(1);
  while (true) {
    cryptoObj.getRandomValues(buf);
    if (buf[0] < limit) {
      return buf[0] % maxExclusive;
    }
  }
}

/**
 * Generates a bias-free cryptographic password of length 12..64 containing
 * at least one character from each enabled character class.
 */
export function generatePassword(
  { length = 20, upper = true, lower = true, digits = true, symbols = true } = {},
  cryptoObj = globalThis.crypto
) {
  const clampedLength = Math.max(12, Math.min(64, Number(length) || 20));
  const activeSets = [];
  if (upper) activeSets.push(CHARSETS.upper);
  if (lower) activeSets.push(CHARSETS.lower);
  if (digits) activeSets.push(CHARSETS.digits);
  if (symbols) activeSets.push(CHARSETS.symbols);

  if (activeSets.length === 0) {
    throw new Error("At least one character set must be enabled");
  }

  const combined = activeSets.join("");
  const chars = [];

  for (const set of activeSets) {
    chars.push(set[randomIndex(set.length, cryptoObj)]);
  }
  while (chars.length < clampedLength) {
    chars.push(combined[randomIndex(combined.length, cryptoObj)]);
  }

  // Unbiased Fisher-Yates shuffle
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomIndex(i + 1, cryptoObj);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }

  return chars.join("");
}
