import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallerInfo, ToolContext } from './context.js';
import { registerResetPassword } from './tools/resetPassword.js';
import { registerUnlockUsers } from './tools/unlockUsers.js';

/**
 * Builds a fresh McpServer. One instance is created per MCP session so that
 * session-scoped caller info (IP, session id) stays isolated between clients.
 */
export function createMcpServer(ctx: ToolContext, caller: () => CallerInfo): McpServer {
  const server = new McpServer(
    {
      name: 'sap-support-mcp',
      version: '0.1.0',
    },
    {
      instructions:
        `SAP support operations for client ${ctx.config.SAP_CLIENT}.\n\n` +
        'Two tools are available:\n' +
        '- sap_reset_password — set a user password to a generated temporary value (initial, must be changed at next logon).\n' +
        '- sap_unlock_users — clear administrator and failed-logon locks for one or more users.\n\n' +
        'A locked user who has also forgotten their password needs BOTH tools: unlock does not change the password, ' +
        'and reset does not clear a lock.\n\n' +
        'Every call requires a `reason` (ticket number or justification) which is written to the audit trail. ' +
        'Use `dryRun: true` first to confirm the user exists and is permitted before making a change. ' +
        'Privileged accounts such as SAP* and DDIC are always refused.',
    }
  );

  registerResetPassword(server, ctx, caller);
  registerUnlockUsers(server, ctx, caller);

  return server;
}
