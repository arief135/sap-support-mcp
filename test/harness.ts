import { mkdtemp, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { loadConfig } from '../src/config.js';
import { createHttpServer } from '../src/http/server.js';
import { SoapRfcClient } from '../src/sap/soap.js';
import { SapUserService } from '../src/sap/userService.js';
import { AuditLog } from '../src/security/audit.js';
import { UserPolicy } from '../src/security/policy.js';
import { startMockSap, type MockSap, type MockUser } from './mockSap.js';

export const TEST_TOKEN = 'test-token-0123456789abcdef';

export interface Harness {
  sap: MockSap;
  url: string;
  auditPath: string;
  connect(token?: string): Promise<Client>;
  auditRecords(): Promise<Record<string, unknown>[]>;
  close(): Promise<void>;
}

export async function startHarness(
  options: { users?: Record<string, MockUser>; env?: Record<string, string> } = {}
): Promise<Harness> {
  const sap = await startMockSap({ users: options.users });
  const auditDir = await mkdtemp(join(tmpdir(), 'sap-mcp-audit-'));
  const auditPath = join(auditDir, 'audit.jsonl');

  const config = loadConfig({
    HOST: '127.0.0.1',
    MCP_AUTH_TOKEN: TEST_TOKEN,
    SAP_BASE_URL: new URL(sap.url).origin,
    SAP_CLIENT: '100',
    SAP_USER: 'RFC_SUPPORT',
    SAP_PASSWORD: 'secret',
    AUDIT_LOG_FILE: auditPath,
    LOG_LEVEL: 'error',
    ...options.env,
  } as NodeJS.ProcessEnv);

  const service = new SapUserService(
    new SoapRfcClient({
      endpoint: config.sapEndpoint,
      username: config.SAP_USER,
      password: config.SAP_PASSWORD,
      timeoutMs: config.SAP_TIMEOUT_MS,
      rejectUnauthorized: config.SAP_REJECT_UNAUTHORIZED,
      language: config.SAP_LANGUAGE,
    })
  );

  const { app, closeAllSessions } = createHttpServer({
    config,
    sap: service,
    policy: new UserPolicy({ allowList: config.USER_ALLOW_LIST, denyList: config.denyList }),
    audit: new AuditLog(auditPath),
  });

  const http: Server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const { port } = http.address() as AddressInfo;
  const url = `http://127.0.0.1:${port}${config.MCP_PATH}`;

  const clients: Client[] = [];

  return {
    sap,
    url,
    auditPath,

    async connect(token = TEST_TOKEN) {
      const client = new Client({ name: 'test-client', version: '1.0.0' });
      const transport = new StreamableHTTPClientTransport(new URL(url), {
        requestInit: { headers: { Authorization: `Bearer ${token}` } },
      });
      await client.connect(transport);
      clients.push(client);
      return client;
    },

    async auditRecords() {
      const raw = await readFile(auditPath, 'utf8').catch(() => '');
      return raw
        .split('\n')
        .filter((line) => line.trim().length > 0)
        .map((line) => JSON.parse(line) as Record<string, unknown>);
    },

    async close() {
      await Promise.allSettled(clients.map((c) => c.close()));
      await closeAllSessions();
      await service.close();
      await new Promise<void>((resolve) => http.close(() => resolve()));
      await sap.close();
    },
  };
}

/** Reads the `structuredContent` a tool returned, typed loosely for assertions. */
export function structured(result: unknown): Record<string, any> {
  const record = result as { structuredContent?: Record<string, unknown> };
  if (!record.structuredContent) throw new Error('tool result had no structuredContent');
  return record.structuredContent;
}
