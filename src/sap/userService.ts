import { SoapRfcClient, asRecord, asString, escapeXml } from './soap.js';
import { SapBapiError, type BapiReturn, type LockStatus, type UserDetail } from './types.js';

/** Extracts and normalises the `RETURN` table from a parsed BAPI response. */
export function readReturnTable(response: Record<string, unknown>): BapiReturn[] {
  const node = response.RETURN;
  if (node === undefined || node === null) return [];

  // BAPI_USER_GET_DETAIL returns RETURN as a table (<RETURN><item>…</item></RETURN>),
  // while some modules return it as a flat structure. Handle both.
  const container = asRecord(node);
  const rows: unknown[] = Array.isArray(container?.item)
    ? container.item
    : Array.isArray(node)
      ? node
      : container
        ? [container]
        : [];

  return rows
    .map((row) => asRecord(row))
    .filter((row): row is Record<string, unknown> => row !== undefined)
    .map((row) => ({
      type: (asString(row.TYPE).toUpperCase() || '') as BapiReturn['type'],
      id: asString(row.ID),
      number: asString(row.NUMBER),
      message: asString(row.MESSAGE),
      messageV1: asString(row.MESSAGE_V1) || undefined,
      messageV2: asString(row.MESSAGE_V2) || undefined,
      messageV3: asString(row.MESSAGE_V3) || undefined,
      messageV4: asString(row.MESSAGE_V4) || undefined,
    }))
    // SAP pads empty table rows; drop rows with neither a type nor a message.
    .filter((row) => row.type !== '' || row.message !== '');
}

export function hasError(returns: BapiReturn[]): boolean {
  return returns.some((row) => row.type === 'E' || row.type === 'A');
}

function summarise(returns: BapiReturn[]): string {
  const relevant = returns.filter((row) => row.type === 'E' || row.type === 'A');
  const source = relevant.length > 0 ? relevant : returns;
  return source.map((row) => row.message || `${row.id}${row.number}`).join('; ') || 'no message';
}

function throwIfError(functionName: string, returns: BapiReturn[]): void {
  if (hasError(returns)) {
    throw new SapBapiError(`${functionName} failed: ${summarise(returns)}`, returns);
  }
}

/**
 * SAP reports "user does not exist" as message class 01, number 124 from
 * BAPI_USER_GET_DETAIL. Detected explicitly so the tools can return a clean
 * "not found" instead of a generic BAPI error.
 */
function isUnknownUser(returns: BapiReturn[]): boolean {
  return returns.some((row) => row.id === '01' && row.number === '124');
}

function readLockStatus(response: Record<string, unknown>): LockStatus {
  const node = asRecord(response.ISLOCKED);
  const isSet = (value: unknown) => asString(value).toUpperCase() === 'L';

  const localLock = isSet(node?.LOCAL_LOCK);
  const wrongLogonLock = isSet(node?.WRNG_LOGON);
  const globalLock = isSet(node?.GLOB_LOCK);
  const noPasswordLock = isSet(node?.NO_USER_PW);

  return {
    localLock,
    wrongLogonLock,
    globalLock,
    noPasswordLock,
    locked: localLock || wrongLogonLock || globalLock || noPasswordLock,
  };
}

export class SapUserService {
  constructor(private readonly client: SoapRfcClient) {}

  async close(): Promise<void> {
    await this.client.close();
  }

  /**
   * Reads a user via BAPI_USER_GET_DETAIL. Returns `null` when the user does not
   * exist in the client rather than throwing.
   */
  async getUser(username: string): Promise<UserDetail | null> {
    const response = await this.client.call(
      'BAPI_USER_GET_DETAIL',
      `<USERNAME>${escapeXml(username)}</USERNAME>` +
        // Suppress the personnel-number read; it needs extra authorization and
        // is irrelevant to lock state.
        `<CACHE_RESULTS>X</CACHE_RESULTS>`
    );

    const returns = readReturnTable(response);
    if (isUnknownUser(returns)) return null;
    throwIfError('BAPI_USER_GET_DETAIL', returns);

    const address = asRecord(response.ADDRESS);
    const logonData = asRecord(response.LOGONDATA);

    return {
      username: asString(response.USERNAME) || username.toUpperCase(),
      exists: true,
      fullName: asString(address?.FULLNAME),
      email: asString(address?.E_MAIL),
      userType: asString(logonData?.USTYP),
      validFrom: asString(logonData?.GLTGV),
      validTo: asString(logonData?.GLTGB),
      lock: readLockStatus(response),
    };
  }

  /**
   * Sets a new password via BAPI_USER_CHANGE. SAP stores a password set this way
   * as *initial*, so the user is forced to choose a new one at next logon.
   *
   * BAPI_USER_CHANGE commits internally, so no separate BAPI_TRANSACTION_COMMIT
   * is issued — which matters here because every SOAP RFC call is its own
   * stateless session and a follow-up commit would land in a different LUW.
   */
  async changePassword(username: string, newPassword: string): Promise<BapiReturn[]> {
    const response = await this.client.call(
      'BAPI_USER_CHANGE',
      `<USERNAME>${escapeXml(username)}</USERNAME>` +
        `<PASSWORD><BAPIPWD>${escapeXml(newPassword)}</BAPIPWD></PASSWORD>` +
        `<PASSWORDX><BAPIPWD>X</BAPIPWD></PASSWORDX>`
    );

    const returns = readReturnTable(response);
    throwIfError('BAPI_USER_CHANGE', returns);
    return returns;
  }

  /**
   * Unlocks a user via BAPI_USER_UNLOCK. This clears the administrator lock and
   * resets the failed-logon counter. Like BAPI_USER_CHANGE it commits internally.
   */
  async unlock(username: string): Promise<BapiReturn[]> {
    const response = await this.client.call(
      'BAPI_USER_UNLOCK',
      `<USERNAME>${escapeXml(username)}</USERNAME>`
    );

    const returns = readReturnTable(response);
    throwIfError('BAPI_USER_UNLOCK', returns);
    return returns;
  }
}
