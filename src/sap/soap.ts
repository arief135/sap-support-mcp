import { XMLParser } from 'fast-xml-parser';
import { Agent, fetch as undiciFetch, type Dispatcher } from 'undici';
import { SapTransportError } from './types.js';
import { log } from '../util/logger.js';

const RFC_NS = 'urn:sap-com:document:sap:rfc:functions';

/**
 * Escapes a value for inclusion in the SOAP body. Everything the caller supplies
 * (usernames, passwords) goes through here — an unescaped `&` or `<` would either
 * corrupt the envelope or, with a hostile value, inject extra RFC parameters.
 */
export function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

const parser = new XMLParser({
  ignoreAttributes: true,
  removeNSPrefix: true,
  trimValues: true,
  parseTagValue: false,
  // `item` is a table row: force an array so a one-row RETURN table and a
  // ten-row one are shaped the same.
  isArray: (name) => name === 'item',
});

export interface SoapRfcClientOptions {
  endpoint: string;
  username: string;
  password: string;
  timeoutMs: number;
  rejectUnauthorized: boolean;
  language: string;
}

/**
 * Minimal SOAP client for the SAP `/sap/bc/soap/rfc` service. Each call is a
 * stateless RFC invocation — there is no shared LUW between calls, which is why
 * only BAPIs that commit internally (the `BAPI_USER_*` family) are used here.
 */
export class SoapRfcClient {
  private readonly dispatcher: Dispatcher;

  constructor(private readonly options: SoapRfcClientOptions) {
    if (!options.rejectUnauthorized) {
      log.warn('TLS certificate verification is disabled for SAP calls', {
        endpoint: options.endpoint,
      });
    }
    this.dispatcher = new Agent({
      connect: { rejectUnauthorized: options.rejectUnauthorized },
      headersTimeout: options.timeoutMs,
      bodyTimeout: options.timeoutMs,
    });
  }

  /** Releases the connection pool. Called on shutdown. */
  async close(): Promise<void> {
    await this.dispatcher.close();
  }

  private authHeader(): string {
    const raw = `${this.options.username}:${this.options.password}`;
    return 'Basic ' + Buffer.from(raw, 'utf8').toString('base64');
  }

  private buildEnvelope(functionName: string, body: string): string {
    return (
      '<?xml version="1.0" encoding="UTF-8"?>' +
      '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"' +
      ` xmlns:urn="${RFC_NS}">` +
      '<soapenv:Header/>' +
      '<soapenv:Body>' +
      `<urn:${functionName}>${body}</urn:${functionName}>` +
      '</soapenv:Body>' +
      '</soapenv:Envelope>'
    );
  }

  /**
   * Invokes an RFC-enabled function module and returns the parsed response body
   * (the contents of `<FUNCTION.Response>`), with namespace prefixes stripped.
   */
  async call(functionName: string, body: string): Promise<Record<string, unknown>> {
    const envelope = this.buildEnvelope(functionName, body);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.options.timeoutMs);

    let response: Awaited<ReturnType<typeof undiciFetch>>;
    try {
      response = await undiciFetch(this.options.endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'text/xml; charset=utf-8',
          SOAPAction: '""',
          Authorization: this.authHeader(),
          'Accept-Language': this.options.language.toLowerCase(),
        },
        body: envelope,
        signal: controller.signal,
        dispatcher: this.dispatcher,
      });
    } catch (error) {
      const cause = error instanceof Error ? error.message : String(error);
      if (controller.signal.aborted) {
        throw new SapTransportError(
          `SAP did not respond within ${this.options.timeoutMs}ms (${functionName})`
        );
      }
      throw new SapTransportError(`Could not reach SAP at ${this.options.endpoint}: ${cause}`);
    } finally {
      clearTimeout(timer);
    }

    const text = await response.text();

    if (response.status === 401) {
      throw new SapTransportError(
        'SAP rejected the service account credentials (HTTP 401). Check SAP_USER / SAP_PASSWORD.',
        { status: 401 }
      );
    }
    if (response.status === 403) {
      throw new SapTransportError(
        'SAP refused the call (HTTP 403). The service account likely lacks S_RFC authorization for the SUSR/SU_USER function group.',
        { status: 403 }
      );
    }
    // A SOAP fault is returned with HTTP 500, so parse before treating status as fatal.
    if (!response.ok && response.status !== 500) {
      throw new SapTransportError(`SAP returned HTTP ${response.status} for ${functionName}`, {
        status: response.status,
        body: text.slice(0, 2000),
      });
    }

    let parsed: Record<string, unknown>;
    try {
      parsed = parser.parse(text) as Record<string, unknown>;
    } catch {
      throw new SapTransportError(`Could not parse the SOAP response from ${functionName}`, {
        status: response.status,
        body: text.slice(0, 2000),
      });
    }

    const envelopeNode = asRecord(parsed.Envelope);
    const bodyNode = asRecord(envelopeNode?.Body);

    if (!bodyNode) {
      throw new SapTransportError(`Unexpected SOAP response shape from ${functionName}`, {
        status: response.status,
        body: text.slice(0, 2000),
      });
    }

    const fault = asRecord(bodyNode.Fault);
    if (fault) {
      const faultString =
        typeof fault.faultstring === 'string' ? fault.faultstring : 'unknown SOAP fault';
      const faultCode = typeof fault.faultcode === 'string' ? fault.faultcode : '';
      throw new SapTransportError(
        `SAP returned a SOAP fault for ${functionName}: ${faultString}${
          faultCode ? ` (${faultCode})` : ''
        }`,
        { status: response.status }
      );
    }

    const result = asRecord(bodyNode[`${functionName}.Response`]) ?? asRecord(bodyNode.Response);
    if (!result) {
      throw new SapTransportError(`SAP response contained no ${functionName}.Response element`, {
        status: response.status,
        body: text.slice(0, 2000),
      });
    }

    return result;
  }
}

export function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

export function asString(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'object') return '';
  return String(value);
}
