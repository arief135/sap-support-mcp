import type { Config } from '../config.js';
import type { AuditLog } from '../security/audit.js';
import type { UserPolicy } from '../security/policy.js';
import type { SapUserService } from '../sap/userService.js';

/** Everything a tool handler needs, assembled once at startup. */
export interface ToolContext {
  config: Config;
  sap: SapUserService;
  policy: UserPolicy;
  audit: AuditLog;
}

/** Per-request identity, extracted from the HTTP layer for the audit trail. */
export interface CallerInfo {
  clientIp?: string;
  sessionId?: string;
}
