import { randomUUID } from 'node:crypto';
import express, { type Request, type Response } from 'express';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { Config } from '../config.js';
import type { CallerInfo, ToolContext } from '../mcp/context.js';
import { createMcpServer } from '../mcp/server.js';
import { bearerAuth } from './auth.js';
import { log } from '../util/logger.js';

interface Session {
  transport: StreamableHTTPServerTransport;
  server: McpServer;
  caller: CallerInfo;
}

function clientIp(req: Request): string | undefined {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.length > 0) {
    return forwarded.split(',')[0]!.trim();
  }
  return req.socket.remoteAddress ?? undefined;
}

function badRequest(res: Response, message: string, code = -32000): void {
  res.status(400).json({ jsonrpc: '2.0', error: { code, message }, id: null });
}

export function createHttpServer(ctx: ToolContext) {
  const config: Config = ctx.config;
  const app = express();

  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  const sessions = new Map<string, Session>();

  // Unauthenticated liveness probe. Deliberately reveals nothing about SAP.
  app.get('/healthz', (_req, res) => {
    res.json({ status: 'ok', sessions: sessions.size });
  });

  app.use(config.MCP_PATH, bearerAuth(config.MCP_AUTH_TOKEN));

  app.post(config.MCP_PATH, async (req, res) => {
    const sessionId = req.headers['mcp-session-id'];

    if (typeof sessionId === 'string') {
      const session = sessions.get(sessionId);
      if (!session) {
        res.status(404).json({
          jsonrpc: '2.0',
          error: { code: -32001, message: 'Unknown or expired MCP session.' },
          id: null,
        });
        return;
      }
      // Refresh the caller address — a session can outlive a single connection.
      session.caller.clientIp = clientIp(req);
      await session.transport.handleRequest(req, res, req.body);
      return;
    }

    if (!isInitializeRequest(req.body)) {
      badRequest(res, 'Missing mcp-session-id header; only an initialize request may omit it.');
      return;
    }

    // New session: build a transport and a dedicated McpServer for it.
    const caller: CallerInfo = { clientIp: clientIp(req) };

    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (id) => {
        caller.sessionId = id;
        sessions.set(id, { transport, server, caller });
        log.info('MCP session initialized', { sessionId: id, clientIp: caller.clientIp });
      },
      onsessionclosed: (id) => {
        sessions.delete(id);
        log.info('MCP session closed', { sessionId: id });
      },
    });

    const server = createMcpServer(ctx, () => caller);

    transport.onclose = () => {
      if (transport.sessionId) sessions.delete(transport.sessionId);
    };

    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  });

  // GET opens the server->client SSE stream; DELETE terminates the session.
  const bySession = async (req: Request, res: Response) => {
    const sessionId = req.headers['mcp-session-id'];
    const session = typeof sessionId === 'string' ? sessions.get(sessionId) : undefined;

    if (!session) {
      res.status(404).json({
        jsonrpc: '2.0',
        error: { code: -32001, message: 'Unknown or expired MCP session.' },
        id: null,
      });
      return;
    }

    await session.transport.handleRequest(req, res);
  };

  app.get(config.MCP_PATH, bySession);
  app.delete(config.MCP_PATH, bySession);

  async function closeAllSessions(): Promise<void> {
    await Promise.allSettled(
      [...sessions.values()].map(async (session) => {
        await session.transport.close();
        await session.server.close();
      })
    );
    sessions.clear();
  }

  return { app, closeAllSessions, sessionCount: () => sessions.size };
}
