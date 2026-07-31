import { z } from 'zod';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallerInfo, ToolContext } from '../context.js';
import { AuditLog } from '../../security/audit.js';
import { normaliseUsername } from '../../security/policy.js';
import { generateTempPassword } from '../../util/password.js';
import { describeError, dryRunField, errorResult, reasonField, toolResult, usernameField } from '../shared.js';

const inputSchema = {
  username: usernameField,
  reason: reasonField,
  dryRun: dryRunField,
};

const outputSchema = {
  status: z.enum(['reset', 'validated', 'denied', 'not_found', 'failed']),
  username: z.string(),
  sapClient: z.string(),
  temporaryPassword: z
    .string()
    .optional()
    .describe('The new temporary password. Present only on a successful reset.'),
  mustChangeAtNextLogon: z.boolean().optional(),
  stillLocked: z
    .boolean()
    .optional()
    .describe(
      'True when the password was reset but the account remains locked — sap_unlock_users is needed as well.'
    ),
  correlationId: z.string(),
  message: z.string(),
};

export function registerResetPassword(
  server: McpServer,
  ctx: ToolContext,
  caller: () => CallerInfo
): void {
  server.registerTool(
    'sap_reset_password',
    {
      title: 'Reset SAP password',
      description:
        'Resets an SAP user password to a generated temporary value via BAPI_USER_CHANGE. ' +
        'The password is set as initial, so the user must choose a new one at next logon. ' +
        'This does NOT unlock a locked account — if the user is locked, call sap_unlock_users as well. ' +
        'Protected accounts (SAP*, DDIC, and anything on the configured deny list) are refused.',
      inputSchema,
      outputSchema,
      annotations: {
        title: 'Reset SAP password',
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async ({ username: rawUsername, reason, dryRun }) => {
      const username = normaliseUsername(rawUsername);
      const correlationId = AuditLog.newCorrelationId();
      const { clientIp, sessionId } = caller();
      const started = Date.now();

      const base = {
        correlationId,
        operation: 'reset_password' as const,
        targetUser: username,
        sapClient: ctx.config.SAP_CLIENT,
        sapEndpoint: ctx.config.sapEndpoint,
        reason,
        clientIp,
        sessionId,
      };

      const decision = ctx.policy.check(username);
      if (!decision.allowed) {
        await ctx.audit.record({ ...base, outcome: 'denied', detail: decision.reason });
        return errorResult(
          {
            status: 'denied',
            username,
            sapClient: ctx.config.SAP_CLIENT,
            correlationId,
            message: decision.reason ?? 'Operation denied by policy.',
          },
          decision.reason ?? 'Operation denied by policy.'
        );
      }

      await ctx.audit.record({ ...base, outcome: 'attempt', detail: dryRun ? 'dry run' : undefined });

      try {
        const user = await ctx.sap.getUser(username);

        if (!user) {
          const message = `User "${username}" does not exist in SAP client ${ctx.config.SAP_CLIENT}.`;
          await ctx.audit.record({
            ...base,
            outcome: 'failed',
            detail: message,
            durationMs: Date.now() - started,
          });
          return errorResult(
            {
              status: 'not_found',
              username,
              sapClient: ctx.config.SAP_CLIENT,
              correlationId,
              message,
            },
            message
          );
        }

        if (dryRun) {
          const message =
            `Dry run: "${username}" exists in client ${ctx.config.SAP_CLIENT} and is permitted by policy. ` +
            `Account is currently ${user.lock.locked ? 'LOCKED' : 'not locked'}. No password was changed.`;
          await ctx.audit.record({
            ...base,
            outcome: 'dry_run',
            detail: message,
            durationMs: Date.now() - started,
          });
          return toolResult(
            {
              status: 'validated',
              username,
              sapClient: ctx.config.SAP_CLIENT,
              stillLocked: user.lock.locked,
              correlationId,
              message,
            },
            message
          );
        }

        const temporaryPassword = generateTempPassword(ctx.config.TEMP_PASSWORD_LENGTH);
        await ctx.sap.changePassword(username, temporaryPassword);

        const message =
          `Password for "${username}" (client ${ctx.config.SAP_CLIENT}) was reset to a temporary value. ` +
          `The user must set a new password at next logon.` +
          (user.lock.locked
            ? ' Note: the account is still locked — run sap_unlock_users to restore access.'
            : '');

        await ctx.audit.record({
          ...base,
          outcome: 'success',
          detail: user.lock.locked ? 'reset; account still locked' : 'reset',
          durationMs: Date.now() - started,
        });

        return toolResult(
          {
            status: 'reset',
            username,
            sapClient: ctx.config.SAP_CLIENT,
            temporaryPassword,
            mustChangeAtNextLogon: true,
            stillLocked: user.lock.locked,
            correlationId,
            message,
          },
          message
        );
      } catch (error) {
        const detail = describeError(error);
        await ctx.audit.record({
          ...base,
          outcome: 'failed',
          detail,
          durationMs: Date.now() - started,
        });
        return errorResult(
          {
            status: 'failed',
            username,
            sapClient: ctx.config.SAP_CLIENT,
            correlationId,
            message: detail,
          },
          detail
        );
      }
    }
  );
}
