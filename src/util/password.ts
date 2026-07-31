import { randomInt } from 'node:crypto';

/**
 * SAP is picky about password content, so the alphabet is deliberately narrow:
 *  - no `!` or `?` (illegal as the first character of an SAP password),
 *  - no characters that get mangled when a password is read aloud on a support
 *    call or pasted through a terminal (`O`/`0`, `l`/`1`/`I`, quotes, backslash).
 */
const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGIT = '23456789';
const SYMBOL = '#$%&*+-=@';
const ALL = UPPER + LOWER + DIGIT + SYMBOL;

function pick(alphabet: string): string {
  return alphabet[randomInt(alphabet.length)]!;
}

/**
 * Generates a temporary password guaranteed to contain at least one character
 * from each class, which satisfies the default `login/min_password_*` profile
 * parameters on a typical system.
 */
export function generateTempPassword(length: number): string {
  if (length < 8) throw new Error('Temporary password must be at least 8 characters');

  const chars = [pick(UPPER), pick(LOWER), pick(DIGIT), pick(SYMBOL)];
  while (chars.length < length) chars.push(pick(ALL));

  // Fisher-Yates with a CSPRNG so the guaranteed classes aren't always in front.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }

  return chars.join('');
}
