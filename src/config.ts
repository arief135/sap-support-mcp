import { z } from 'zod';

/**
 * All configuration comes from the environment. Nothing here has a default that
 * would silently point at a real SAP system or disable a guardrail.
 */
const csv = z
  .string()
  .transform((raw) =>
    raw
      .split(',')
      .map((entry) => entry.trim().toUpperCase())
      .filter((entry) => entry.length > 0)
  );

const bool = z
  .string()
  .transform((raw) => ['1', 'true', 'yes', 'on'].includes(raw.trim().toLowerCase()));

/**
 * SAP delivers these with well-known passwords and sweeping authorizations. A
 * support agent must never be able to reset or unlock them through this server,
 * so they are denied even when the operator supplies no deny list at all.
 */
export const BUILTIN_DENY_LIST = [
  'SAP*',
  'DDIC',
  'SAPCPIC',
  'EARLYWATCH',
  'TMSADM',
  'SAPSUPPORT',
  'ADS_AGENT',
  'ADSUSER',
];

const schema = z.object({
  HOST: z.string().default('127.0.0.1'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  MCP_PATH: z.string().startsWith('/').default('/mcp'),

  /** Bearer token every MCP client must present. Required — there is no unauthenticated mode. */
  MCP_AUTH_TOKEN: z.string().min(16, 'MCP_AUTH_TOKEN must be at least 16 characters'),

  SAP_BASE_URL: z.url({ protocol: /^https?$/ }),
  SAP_SOAP_PATH: z.string().startsWith('/').default('/sap/bc/soap/rfc'),
  SAP_CLIENT: z.string().regex(/^\d{3}$/, 'SAP_CLIENT must be a 3-digit client number'),
  SAP_USER: z.string().min(1),
  SAP_PASSWORD: z.string().min(1),
  SAP_LANGUAGE: z.string().length(2).default('EN'),
  SAP_TIMEOUT_MS: z.coerce.number().int().min(1000).max(300_000).default(30_000),
  /** Only set to false for a sandbox with a self-signed certificate. */
  SAP_REJECT_UNAUTHORIZED: bool.default(true),

  /** If set, ONLY these users may be targeted (wildcards allowed, e.g. `SUPPORT_*`). */
  USER_ALLOW_LIST: csv.default([]),
  /** Always denied, merged on top of BUILTIN_DENY_LIST. Deny always beats allow. */
  USER_DENY_LIST: csv.default([]),

  /** JSONL audit trail. Every attempt is appended here before and after the SAP call. */
  AUDIT_LOG_FILE: z.string().default('audit/sap-support-mcp.audit.jsonl'),

  /** Length of generated temporary passwords. SAP accepts up to 40 characters. */
  TEMP_PASSWORD_LENGTH: z.coerce.number().int().min(8).max(40).default(16),

  LOG_LEVEL: z.enum(['debug', 'info', 'warn', 'error']).default('info'),
});

export type Config = z.infer<typeof schema> & {
  sapEndpoint: string;
  denyList: string[];
};

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = schema.safeParse(env);

  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((issue) => `  - ${issue.path.join('.') || '(root)'}: ${issue.message}`)
      .join('\n');
    throw new Error(`Invalid configuration:\n${issues}`);
  }

  const value = parsed.data;
  const base = value.SAP_BASE_URL.replace(/\/+$/, '');
  const endpoint = new URL(base + value.SAP_SOAP_PATH);
  endpoint.searchParams.set('sap-client', value.SAP_CLIENT);

  return {
    ...value,
    sapEndpoint: endpoint.toString(),
    denyList: [...new Set([...BUILTIN_DENY_LIST, ...value.USER_DENY_LIST])],
  };
}
