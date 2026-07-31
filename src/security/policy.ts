/**
 * Decides whether a given SAP user may be targeted by the support tools.
 *
 * Rules, in order:
 *  1. The name must be a syntactically valid SAP user id.
 *  2. If it matches the deny list (built-in + configured), it is rejected.
 *  3. If an allow list is configured, it must also match that.
 *
 * Deny always beats allow, so adding `*` to the allow list cannot expose SAP*.
 */

export interface PolicyDecision {
  allowed: boolean;
  reason?: string;
}

export interface PolicyOptions {
  allowList: string[];
  denyList: string[];
}

/**
 * SAP user names are up to 12 characters, upper case, and exclude a handful of
 * characters. `*` is legal in a name (SAP*), which is exactly why it is denied.
 */
const VALID_USERNAME = /^[A-Z0-9_\-.*#$@]{1,12}$/;

/** Converts a `SUPPORT_*` style pattern into an anchored regex. */
function patternToRegex(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`);
}

export function normaliseUsername(raw: string): string {
  return raw.trim().toUpperCase();
}

export class UserPolicy {
  private readonly allow: { pattern: string; regex: RegExp }[];
  private readonly deny: { pattern: string; regex: RegExp }[];

  constructor(options: PolicyOptions) {
    const compile = (patterns: string[]) =>
      patterns.map((pattern) => ({ pattern, regex: patternToRegex(normaliseUsername(pattern)) }));

    this.allow = compile(options.allowList);
    this.deny = compile(options.denyList);
  }

  check(rawUsername: string): PolicyDecision {
    const username = normaliseUsername(rawUsername);

    if (username.length === 0) {
      return { allowed: false, reason: 'Username is empty.' };
    }
    if (!VALID_USERNAME.test(username)) {
      return {
        allowed: false,
        reason: `"${username}" is not a valid SAP user name (max 12 characters, A-Z 0-9 _ - . * # $ @).`,
      };
    }

    // Deny list is evaluated first and is not overridable.
    const denied = this.deny.find((entry) => entry.regex.test(username));
    if (denied) {
      return {
        allowed: false,
        reason: `User "${username}" is protected by the deny list (matched "${denied.pattern}"). Reset and unlock must be performed by a Basis administrator.`,
      };
    }

    if (this.allow.length > 0) {
      const permitted = this.allow.some((entry) => entry.regex.test(username));
      if (!permitted) {
        return {
          allowed: false,
          reason: `User "${username}" is outside the configured allow list (USER_ALLOW_LIST).`,
        };
      }
    }

    return { allowed: true };
  }
}
