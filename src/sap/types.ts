/** A single row of a BAPI `RETURN` table. */
export interface BapiReturn {
  /** S=success, I=info, W=warning, E=error, A=abort. */
  type: 'S' | 'I' | 'W' | 'E' | 'A' | '';
  id: string;
  number: string;
  message: string;
  messageV1?: string;
  messageV2?: string;
  messageV3?: string;
  messageV4?: string;
}

export interface LockStatus {
  /** Administrator lock (SU01 "Lock/Unlock"). */
  localLock: boolean;
  /** Lock caused by too many failed logon attempts. */
  wrongLogonLock: boolean;
  /** Global lock set by central user administration. */
  globalLock: boolean;
  /** "No password logon possible" flag. */
  noPasswordLock: boolean;
  /** True when any of the above is set. */
  locked: boolean;
}

export interface UserDetail {
  username: string;
  exists: true;
  fullName: string;
  email: string;
  userType: string;
  validFrom: string;
  validTo: string;
  lock: LockStatus;
}

/** Raised when SAP is unreachable, rejects the credentials, or returns a SOAP fault. */
export class SapTransportError extends Error {
  constructor(
    message: string,
    readonly detail?: { status?: number; body?: string }
  ) {
    super(message);
    this.name = 'SapTransportError';
  }
}

/** Raised when the RFC completed but the BAPI `RETURN` table reports E or A. */
export class SapBapiError extends Error {
  constructor(
    message: string,
    readonly returns: BapiReturn[]
  ) {
    super(message);
    this.name = 'SapBapiError';
  }
}
