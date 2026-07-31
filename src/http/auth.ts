import { timingSafeEqual } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  // timingSafeEqual throws on length mismatch, so compare lengths separately —
  // the length of a bearer token is not the secret.
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Requires `Authorization: Bearer <token>` on every MCP request. Without this,
 * anyone who can reach the port could reset SAP passwords.
 */
export function bearerAuth(expectedToken: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const header = req.headers.authorization;

    if (!header || !header.startsWith('Bearer ')) {
      res
        .status(401)
        .set('WWW-Authenticate', 'Bearer realm="sap-support-mcp"')
        .json({
          jsonrpc: '2.0',
          error: { code: -32001, message: 'Unauthorized: a Bearer token is required.' },
          id: null,
        });
      return;
    }

    if (!safeEqual(header.slice('Bearer '.length).trim(), expectedToken)) {
      res.status(403).json({
        jsonrpc: '2.0',
        error: { code: -32003, message: 'Forbidden: invalid Bearer token.' },
        id: null,
      });
      return;
    }

    next();
  };
}
