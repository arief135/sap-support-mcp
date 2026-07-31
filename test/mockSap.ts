import { createServer, type Server } from 'node:http';
import { AddressInfo } from 'node:net';

export interface MockUser {
  fullName?: string;
  email?: string;
  password?: string;
  localLock?: boolean;
  wrongLogonLock?: boolean;
  globalLock?: boolean;
}

export interface MockSap {
  url: string;
  users: Map<string, MockUser>;
  /** Every function module invoked, in order. */
  calls: { fn: string; username: string; body: string }[];
  /** Force the next call to a given function module to fail with a SOAP fault. */
  faultOn: Set<string>;
  close(): Promise<void>;
}

const NS = ' xmlns:n0="urn:sap-com:document:sap:rfc:functions"';

function envelope(inner: string): string {
  return (
    '<?xml version="1.0" encoding="utf-8"?>' +
    '<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/">' +
    `<soap-env:Body>${inner}</soap-env:Body>` +
    '</soap-env:Envelope>'
  );
}

function returnRow(type: string, id: string, num: string, message: string): string {
  return `<item><TYPE>${type}</TYPE><ID>${id}</ID><NUMBER>${num}</NUMBER><MESSAGE>${message}</MESSAGE><LOG_NO/><LOG_MSG_NO>000000</LOG_MSG_NO></item>`;
}

function lockFlag(locked: boolean | undefined): string {
  return locked ? 'L' : 'U';
}

/**
 * The real SAP SOAP handler decodes XML entities before the value reaches the
 * function module. This mock pulls values out with a regex, so it has to do the
 * same — otherwise a password containing `&` would compare unequal.
 */
function unescapeXml(value: string): string {
  return value
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

/**
 * Minimal stand-in for `/sap/bc/soap/rfc` that implements the three function
 * modules this server calls, including SAP's real error shapes (message 01/124
 * for an unknown user, HTTP 401 for bad credentials).
 */
export async function startMockSap(
  options: { username?: string; password?: string; users?: Record<string, MockUser> } = {}
): Promise<MockSap> {
  const expectUser = options.username ?? 'RFC_SUPPORT';
  const expectPass = options.password ?? 'secret';

  const users = new Map<string, MockUser>(
    Object.entries(options.users ?? {}).map(([name, user]) => [name.toUpperCase(), { ...user }])
  );
  const calls: MockSap['calls'] = [];
  const faultOn = new Set<string>();

  const server: Server = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      const auth = req.headers.authorization ?? '';
      const expected =
        'Basic ' + Buffer.from(`${expectUser}:${expectPass}`, 'utf8').toString('base64');

      if (auth !== expected) {
        res.writeHead(401, { 'Content-Type': 'text/plain' });
        res.end('Unauthorized');
        return;
      }

      const fnMatch = /<urn:(BAPI_[A-Z_0-9]+)>/.exec(body);
      const fn = fnMatch?.[1] ?? '';
      const usernameMatch = /<USERNAME>([^<]*)<\/USERNAME>/.exec(body);
      const username = unescapeXml(usernameMatch?.[1] ?? '').toUpperCase();

      calls.push({ fn, username, body });

      if (faultOn.has(fn)) {
        res.writeHead(500, { 'Content-Type': 'text/xml' });
        res.end(
          envelope(
            '<soap-env:Fault><faultcode>SOAP-ENV:Server</faultcode>' +
              '<faultstring>SYSTEM_FAILURE</faultstring></soap-env:Fault>'
          )
        );
        return;
      }

      const user = users.get(username);
      const respond = (xml: string) => {
        res.writeHead(200, { 'Content-Type': 'text/xml; charset=utf-8' });
        res.end(envelope(xml));
      };

      if (fn === 'BAPI_USER_GET_DETAIL') {
        if (!user) {
          respond(
            `<n0:BAPI_USER_GET_DETAIL.Response${NS}><RETURN>` +
              returnRow('E', '01', '124', `User ${username} does not exist`) +
              '</RETURN></n0:BAPI_USER_GET_DETAIL.Response>'
          );
          return;
        }
        respond(
          `<n0:BAPI_USER_GET_DETAIL.Response${NS}>` +
            `<USERNAME>${username}</USERNAME>` +
            `<ADDRESS><FULLNAME>${user.fullName ?? ''}</FULLNAME><E_MAIL>${
              user.email ?? ''
            }</E_MAIL></ADDRESS>` +
            '<LOGONDATA><USTYP>A</USTYP><GLTGV>00000000</GLTGV><GLTGB>00000000</GLTGB></LOGONDATA>' +
            `<ISLOCKED><WRNG_LOGON>${lockFlag(user.wrongLogonLock)}</WRNG_LOGON>` +
            `<LOCAL_LOCK>${lockFlag(user.localLock)}</LOCAL_LOCK>` +
            `<GLOB_LOCK>${lockFlag(user.globalLock)}</GLOB_LOCK>` +
            '<NO_USER_PW>U</NO_USER_PW></ISLOCKED>' +
            '<RETURN/>' +
            '</n0:BAPI_USER_GET_DETAIL.Response>'
        );
        return;
      }

      if (fn === 'BAPI_USER_CHANGE') {
        if (!user) {
          respond(
            `<n0:BAPI_USER_CHANGE.Response${NS}><RETURN>` +
              returnRow('E', '01', '124', `User ${username} does not exist`) +
              '</RETURN></n0:BAPI_USER_CHANGE.Response>'
          );
          return;
        }
        const pwd = /<PASSWORD><BAPIPWD>([^<]*)<\/BAPIPWD><\/PASSWORD>/.exec(body)?.[1] ?? '';
        user.password = unescapeXml(pwd);
        respond(
          `<n0:BAPI_USER_CHANGE.Response${NS}><RETURN>` +
            returnRow('S', '01', '039', `User ${username} was changed`) +
            '</RETURN></n0:BAPI_USER_CHANGE.Response>'
        );
        return;
      }

      if (fn === 'BAPI_USER_UNLOCK') {
        if (!user) {
          respond(
            `<n0:BAPI_USER_UNLOCK.Response${NS}><RETURN>` +
              returnRow('E', '01', '124', `User ${username} does not exist`) +
              '</RETURN></n0:BAPI_USER_UNLOCK.Response>'
          );
          return;
        }
        // Matches real behaviour: the administrator lock and the failed-logon
        // counter are cleared, a CUA global lock is not.
        user.localLock = false;
        user.wrongLogonLock = false;
        respond(
          `<n0:BAPI_USER_UNLOCK.Response${NS}><RETURN>` +
            returnRow('S', '01', '113', `User ${username} was unlocked`) +
            '</RETURN></n0:BAPI_USER_UNLOCK.Response>'
        );
        return;
      }

      res.writeHead(500, { 'Content-Type': 'text/xml' });
      res.end(
        envelope(
          '<soap-env:Fault><faultcode>SOAP-ENV:Client</faultcode>' +
            `<faultstring>Function ${fn} not found</faultstring></soap-env:Fault>`
        )
      );
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;

  return {
    url: `http://127.0.0.1:${port}/sap/bc/soap/rfc`,
    users,
    calls,
    faultOn,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
