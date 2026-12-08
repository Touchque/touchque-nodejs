// src/core/requestId.ts
// The X-Request-Id every API call carries: the caller's own, or a generated `rq_` id.

import * as crypto from 'crypto';

/** The header Touchque reads and answers with. */
export const REQUEST_ID_HEADER = 'X-Request-Id';

const VALID = /^[A-Za-z0-9._-]{1,64}$/;
const ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

/** True when Touchque keeps `id` as sent: 1-64 of `A-Z a-z 0-9 . _ -`. */
export function isValidRequestId(id: unknown): id is string {
  return typeof id === 'string' && VALID.test(id);
}

/** A new id: `rq_` and 16 random lowercase base32 characters. */
export function newRequestId(): string {
  const bytes = crypto.randomBytes(16);
  let out = 'rq_';
  for (let i = 0; i < 16; i++) out += ALPHABET[bytes[i] & 31];
  return out;
}

/** The id to send: the provider's when it gives a valid one, else a new one. A provider that throws is ignored. */
export function outgoingRequestId(provider?: () => string | null | undefined): string {
  if (provider) {
    try {
      const own = provider();
      if (isValidRequestId(own)) return own;
    } catch { /* a provider must never break a request */ }
  }
  return newRequestId();
}

/**
 * The id Touchque answered with: the response header, else (on a 5xx only) the body's
 * `requestId`, else the one sent. A 4xx body's `requestId` is an approval request's id.
 */
export function answeredRequestId(header: unknown, body: unknown, sent: string, status: number): string {
  const h = Array.isArray(header) ? header[0] : header;
  if (typeof h === 'string' && h) return h;
  const b = status >= 500 && body && typeof body === 'object' ? (body as Record<string, unknown>).requestId : undefined;
  if (typeof b === 'string' && b) return b;
  return sent;
}
