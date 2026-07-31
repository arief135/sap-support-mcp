import { loadConfig } from './config.js';
import { createHttpServer } from './http/server.js';
import { SoapRfcClient } from './sap/soap.js';
import { SapUserService } from './sap/userService.js';
import { AuditLog } from './security/audit.js';
import { UserPolicy } from './security/policy.js';
import { log, setLogLevel } from './util/logger.js';

/** Loads a local .env if present. No dependency needed — Node 20.12+ ships this. */
function loadDotEnv(): void {
  try {
    process.loadEnvFile();
  } catch {
    // No .env file — configuration comes from the real environment.
  }
}

async function main(): Promise<void> {
  loadDotEnv();
  const config = loadConfig();
  setLogLevel(config.LOG_LEVEL);

  const sap = new SapUserService(
    new SoapRfcClient({
      endpoint: config.sapEndpoint,
      username: config.SAP_USER,
      password: config.SAP_PASSWORD,
      timeoutMs: config.SAP_TIMEOUT_MS,
      rejectUnauthorized: config.SAP_REJECT_UNAUTHORIZED,
      language: config.SAP_LANGUAGE,
    })
  );

  const ctx = {
    config,
    sap,
    policy: new UserPolicy({ allowList: config.USER_ALLOW_LIST, denyList: config.denyList }),
    audit: new AuditLog(config.AUDIT_LOG_FILE),
  };

  const { app, closeAllSessions } = createHttpServer(ctx);

  const httpServer = app.listen(config.PORT, config.HOST, () => {
    log.info('sap-support-mcp listening', {
      url: `http://${config.HOST}:${config.PORT}${config.MCP_PATH}`,
      sapEndpoint: config.sapEndpoint,
      sapClient: config.SAP_CLIENT,
      sapUser: config.SAP_USER,
      allowList: config.USER_ALLOW_LIST.length > 0 ? config.USER_ALLOW_LIST : '(none — all except deny list)',
      denyList: config.denyList,
      auditLog: config.AUDIT_LOG_FILE,
    });
  });

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    log.info('Shutting down', { signal });

    httpServer.close();
    await closeAllSessions();
    await sap.close();

    // Give in-flight audit writes a moment to flush before exiting.
    setTimeout(() => process.exit(0), 250).unref();
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`sap-support-mcp failed to start:\n${message}\n`);
  process.exit(1);
});
