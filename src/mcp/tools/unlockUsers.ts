import { z } from 'zod';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallerInfo, ToolContext } from '../context.js';
import { AuditLog } from '../../security/audit.js';
import { normaliseUsername } from '../../security/policy.js';
import { describeError, dryRunField, errorResult, reasonField, toolResult } from '../shared.js';

const MAX_BATCH = 25;

const inputSchema = {
  usernames: z
    .array(z.string().min(1).max(12))
    .min(1)
    .max(MAX_BATCH)
    .describe(`SAP user names to unlock (1-${MAX_BATCH}, case-insensitive).`),
  reason: reasonField,
  dryRun: dryRunField,
};

const resultSchema = z.object({
  username: z.string(),
  status: z.enum(['unlocked', 'already_unlocked', 'validated', 'denied', 'not_found', 'failed']),
  wasLocked: z.boolean().optional(),
  lockReasons: z
    .array(z.string())
    .optional()
    .describe('Which locks were set before the operation: admin, failed_logons, global, no_password.'),
  message: z.string(),
});

const outputSchema = {
  correlationId: z.string(),
  sapClient: z.string(),
  requested: z.number(),
  unlocked: z.number(),
  failed: z.number(),
  results: z.array(resultSchema),
  message: z.string(),
};

function lockReasons(lock: {
  localLock: boolean;
  wrongLogonLock: boolean;
  globalLock: boolean;
  noPasswordLock: boolean;
}): string[] {
  const reasons: string[] = [];
  if (lock.localLock) reasons.push('admin');
  if (lock.wrongLogonLock) reasons.push('failed_logons');
  if (lock.globalLock) reasons.push('global');
  if (lock.noPasswordLock) reasons.push('no_password');
  return reasons;
}

export function registerUnlockUsers(
  server: McpServer,
  ctx: ToolContext,
  caller: () => CallerInfo
): void {
  server.registerTool(
    'sap_unlock_users',
    {
      title: 'Unlock SAP users',
      description:
        'Unlocks one or more SAP users via BAPI_USER_UNLOCK, clearing the administrator lock and ' +
        'resetting the failed-logon counter. Does not change passwords — pair with sap_reset_password ' +
        'when the user has also forgotten their password. Each user is evaluated independently: one ' +
        'failure does not abort the rest of the batch. Protected accounts (SAP*, DDIC, and anything on ' +
        'the configured deny list) are refused.',
      inputSchema,
      outputSchema,
      annotations: {
        title: 'Unlock SAP users',
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true,
      },
    },
    async ({ usernames, reason, dryRun }) => {
      const correlationId = AuditLog.newCorrelationId();
      const { clientIp, sessionId } = caller();

      // De-duplicate so a repeated name in the batch is not audited twice.
      const targets = [...new Set(usernames.map(normaliseUsername))];
      const results: z.infer<typeof resultSchema>[] = [];

      for (const username of targets) {
        const started = Date.now();
        const base = {
          correlationId,
          operation: 'unlock_user' as const,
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
          results.push({
            username,
            status: 'denied',
            message: decision.reason ?? 'Operation denied by policy.',
          });
          continue;
        }

        await ctx.audit.record({
          ...base,
          outcome: 'attempt',
          detail: dryRun ? 'dry run' : undefined,
        });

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
            results.push({ username, status: 'not_found', message });
            continue;
          }

          const reasons = lockReasons(user.lock);

          if (dryRun) {
            const message = user.lock.locked
              ? `Dry run: "${username}" is locked (${reasons.join(', ')}) and would be unlocked.`
              : `Dry run: "${username}" is not locked; unlocking would be a no-op.`;
            await ctx.audit.record({
              ...base,
              outcome: 'dry_run',
              detail: message,
              durationMs: Date.now() - started,
            });
            results.push({
              username,
              status: 'validated',
              wasLocked: user.lock.locked,
              lockReasons: reasons,
              message,
            });
            continue;
          }

          if (!user.lock.locked) {
            const message = `User "${username}" was already unlocked; no change made.`;
            await ctx.audit.record({
              ...base,
              outcome: 'success',
              detail: 'already unlocked, no-op',
              durationMs: Date.now() - started,
            });
            results.push({
              username,
              status: 'already_unlocked',
              wasLocked: false,
              lockReasons: [],
              message,
            });
            continue;
          }

          await ctx.sap.unlock(username);

          // A global (CUA) lock is not cleared by BAPI_USER_UNLOCK in the child
          // system, so confirm the resulting state rather than assuming success.
          const after = await ctx.sap.getUser(username);
          const stillLocked = after?.lock.locked ?? false;

          const message = stillLocked
            ? `"${username}" was unlocked, but a lock is still present (${lockReasons(
                after!.lock
              ).join(', ')}). A global lock must be cleared in the central CUA system.`
            : `"${username}" was unlocked (was: ${reasons.join(', ')}).`;

          await ctx.audit.record({
            ...base,
            outcome: stillLocked ? 'failed' : 'success',
            detail: message,
            durationMs: Date.now() - started,
          });

          results.push({
            username,
            status: stillLocked ? 'failed' : 'unlocked',
            wasLocked: true,
            lockReasons: reasons,
            message,
          });
        } catch (error) {
          const detail = describeError(error);
          await ctx.audit.record({
            ...base,
            outcome: 'failed',
            detail,
            durationMs: Date.now() - started,
          });
          results.push({ username, status: 'failed', message: detail });
        }
      }

      const unlocked = results.filter(
        (r) => r.status === 'unlocked' || r.status === 'already_unlocked'
      ).length;
      const failed = results.filter(
        (r) => r.status === 'failed' || r.status === 'denied' || r.status === 'not_found'
      ).length;

      const summary = dryRun
        ? `Dry run over ${results.length} user(s) in client ${ctx.config.SAP_CLIENT}; nothing was changed.`
        : `${unlocked} of ${results.length} user(s) unlocked in client ${ctx.config.SAP_CLIENT}` +
          (failed > 0 ? `, ${failed} failed.` : '.');

      const detail = results.map((r) => `- ${r.username}: ${r.message}`).join('\n');
      const structured = {
        correlationId,
        sapClient: ctx.config.SAP_CLIENT,
        requested: results.length,
        unlocked,
        failed,
        results,
        message: summary,
      };

      // Only a total failure marks the call as an error; a partial batch success
      // is a normal result the caller needs to read per user.
      return failed === results.length && !dryRun
        ? errorResult(structured, `${summary}\n${detail}`)
        : toolResult(structured, `${summary}\n${detail}`);
    }
  );
}
