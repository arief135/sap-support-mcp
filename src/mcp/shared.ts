import { z } from 'zod';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { SapBapiError, SapTransportError } from '../sap/types.js';

export const usernameField = z
  .string()
  .min(1)
  .max(12)
  .describe('SAP user name (case-insensitive, max 12 characters).');

export const reasonField = z
  .string()
  .min(3)
  .max(200)
  .describe(
    'Why the operation is being performed — a ticket number or short justification. Recorded in the audit trail.'
  );

export const dryRunField = z
  .boolean()
  .default(false)
  .describe(
    'When true, validate only: check the policy and confirm the user exists in SAP, but make no change.'
  );

/** Builds a tool result whose text block mirrors the structured payload. */
export function toolResult(structured: Record<string, unknown>, summary: string): CallToolResult {
  return {
    content: [{ type: 'text', text: summary }],
    structuredContent: structured,
  };
}

export function errorResult(structured: Record<string, unknown>, summary: string): CallToolResult {
  return {
    content: [{ type: 'text', text: summary }],
    structuredContent: structured,
    isError: true,
  };
}

/**
 * Turns an exception into a message that is useful to a support agent without
 * leaking the SAP service account, the endpoint credentials, or a stack trace.
 */
export function describeError(error: unknown): string {
  if (error instanceof SapBapiError) return error.message;
  if (error instanceof SapTransportError) return error.message;
  if (error instanceof Error) return `Unexpected error: ${error.message}`;
  return `Unexpected error: ${String(error)}`;
}
