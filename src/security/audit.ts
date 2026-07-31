import { appendFile, mkdir } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { log } from '../util/logger.js';

export type AuditOutcome = 'attempt' | 'success' | 'denied' | 'failed' | 'dry_run';

export interface AuditEvent {
  /** Correlates the `attempt` record with its `success` / `failed` / `denied` record. */
  correlationId: string;
  operation: 'reset_password' | 'unlock_user';
  outcome: AuditOutcome;
  targetUser: string;
  sapClient: string;
  sapEndpoint: string;
  /** Free-text justification supplied by the caller (ticket number, etc.). */
  reason?: string;
  /** MCP session id, so multiple operations from one client can be tied together. */
  sessionId?: string;
  /** Source address of the MCP client. */
  clientIp?: string;
  detail?: string;
  durationMs?: number;
}

/**
 * Append-only JSONL audit trail. Every operation writes an `attempt` record
 * before touching SAP and a terminal record afterwards, so a crash mid-call
 * still leaves evidence that the call was made.
 *
 * Passwords are never accepted by this interface — there is no field for one.
 */
export class AuditLog {
  private readonly file: string;
  private ready: Promise<void> | null = null;
  /** Serialises appends so concurrent tool calls cannot interleave partial lines. */
  private queue: Promise<void> = Promise.resolve();

  constructor(file: string) {
    this.file = resolve(file);
  }

  static newCorrelationId(): string {
    return randomUUID();
  }

  private async ensureDir(): Promise<void> {
    this.ready ??= mkdir(dirname(this.file), { recursive: true }).then(() => undefined);
    return this.ready;
  }

  record(event: AuditEvent): Promise<void> {
    const line =
      JSON.stringify({
        ts: new Date().toISOString(),
        ...event,
      }) + '\n';

    this.queue = this.queue
      .then(() => this.ensureDir())
      .then(() => appendFile(this.file, line, 'utf8'))
      .catch((error: unknown) => {
        // An audit write failure must be loud, but it must not swallow the
        // operation's own result — the caller still gets the SAP outcome.
        log.error('Failed to write audit record', {
          file: this.file,
          error: error instanceof Error ? error.message : String(error),
          event,
        });
      });

    // Mirror to the operational log so a shipped stdout/stderr stream also has it.
    log.info(`audit:${event.operation}:${event.outcome}`, {
      correlationId: event.correlationId,
      targetUser: event.targetUser,
      sapClient: event.sapClient,
    });

    return this.queue;
  }
}
