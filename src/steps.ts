// src/steps.ts
// The headless step-up flow shared by every integration (Express, Next.js,
// touchqueRouter, or your own framework): start → show the step in YOUR UI →
// check → complete exactly once.
//
// A "step" is plain JSON that is safe to send to the browser: what state the
// approval is in and whatever the user has to see (the matching number, the
// enrollment QR code, the offline QR code). It never contains API secrets.

import * as crypto from 'crypto';
import type { HttpClient } from './core/HttpClient';
import type { Auth } from './resources/Auth';
import type { Login } from './resources/Login';
import type { Offline } from './resources/Offline';
import type { ApprovalAssurance, LoginRequestDetails, RiskReason } from './types';
import { TouchqueAPIError, TouchqueConfigError, TouchqueError } from './errors';
import { detailsDigest } from './approvalProof';

export type StepState =
  | 'waiting' // push sent — show `number` (if any) and wait
  | 'approved'
  | 'rejected'
  | 'expired'
  | 'enroll' // no phone linked yet — show `enroll.qrCodeDataUrl`
  | 'passkey_required' // policy: approve with a passkey (browser ceremony)
  | 'offline' // offline approval started — show `offline.qrDataUrl` (and `offline.challengeCode`), ask for the code
  | 'blocked' // refused by policy / risk / action disabled — see `reason`
  | 'frozen' // too many rejections — see `retryAfter`
  | 'rate_limited'; // too many requests — see `retryAfter`

export interface Step {
  state: StepState;
  requestId?: string;
  /** Number matching: show this on screen; the user picks it on the phone. */
  number?: string;
  expiresAt?: string;
  /** Transaction details the phone shows (amount, recipient…). */
  details?: Array<{ label: string; value: string }>;
  enroll?: { qrCodeDataUrl: string; recoveryCodes?: string[]; expiresAt?: string };
  offline?: {
    challengeId: string;
    qrDataUrl?: string;
    expiresAt?: string;
    totpAvailable?: boolean;
    attemptsLeft?: number;
    /** Number matching: print this under the QR; the phone offers it among two decoys. */
    challengeCode?: string;
  };
  reason?: string;
  /**
   * "Why?" case code of this decision (`K7P-2QX`): show it with the step
   * ("Tell your support team: K7P-2QX"). Safe for the browser.
   */
  caseCode?: string;
  /** Why number matching, a passkey or a refusal (plain English, a fixed list, never a score). */
  reasons?: RiskReason[];
  retryAfter?: number;
  assurance?: ApprovalAssurance;
  /**
   * Only when the workspace collects behavioural signals: lets the browser
   * post them for this request (`@touchque/web` does it when given
   * `telemetry`). Scoped to this one request, not a credential.
   */
  telemetryToken?: string;
  /**
   * Mirror Alarm: the page showing this step loads `url` and beacons to it
   * (`@touchque/web` does it), so a phishing proxy in front of your site is
   * caught. Only on the first waiting step.
   */
  canary?: { url: string };
}

export interface StartOptions {
  /** Your user's id in YOUR system (email, user id…). */
  user: string;
  /** Shown on the phone and bound to the approval. Build it from server-side state. */
  details?: LoginRequestDetails;
  /** Your own transaction id, bound to the approval. */
  referenceId?: string;
  /**
   * End user's IP / user agent (location and device shown on the phone): sent
   * with the approval, and with a first-time QR as its setup context.
   */
  ip?: string;
  userAgent?: string;
  /**
   * Show an enrollment QR when the user has not linked a phone yet (default true).
   * With false such a user gets `{ state: 'enroll', reason: 'enrollment_off' }`: no QR.
   */
  enroll?: boolean;
  /**
   * Silent sign-ins: the browser's device-bound key proof (`X-Touchque-Browser`),
   * passed through untouched. Once the user approves, Touchque knows this browser.
   */
  browserProof?: string;
  /** For your Touchque Actions only (`event.context`): roles, plan, amount… Never shown on the phone. */
  context?: Record<string, unknown>;
  /**
   * The page's Device risk identification, as it came (`touchque_request_id` or `X-Touchque-Device`):
   * sent as `deviceRiskRequestId` whenever it is a string (`''` says the page should have carried
   * one and did not), cut to 64 characters.
   */
  deviceRiskRequestId?: string;
  /** The silent check (or passkey step-up) this push follows: its `correlationId`. */
  parentCorrelationId?: string;
  /** Your page can run the passkey step (`state: 'passkey_required'`) for this request. */
  passkeyCapable?: boolean;
}

export interface Approval {
  requestId: string;
  user: string;
  action: string;
  /** How it was approved; `phishingResistant` is true only for passkeys. */
  assurance: ApprovalAssurance | null;
  confirmedVia: string | null;
  /** Device-signed proof of what was approved (see verifyApprovalProof). */
  approvalProof: unknown;
  /**
   * Vishing Shield: approved on the phone during a call. Let the user in but
   * treat the session as limited: Touchque refuses their critical actions
   * until the phone re-confirms (`APPROVAL_RECONFIRMED`), and
   * `APPROVAL_REVOKED` means end it.
   */
  provisional?: boolean;
  /** The user took this approval back (see `revokeReason`). */
  revoked?: boolean;
  revokeReason?: 'UNDO' | 'COACHED' | null;
  reconfirmedAt?: string | null;
  /**
   * Silent sign-ins only (`assurance.method === 'silent'`, `confirmedVia: 'SILENT'`):
   * nothing was sent to the phone; why Touchque let this known browser in.
   */
  reasons?: RiskReason[];
}

type Resources = { http: HttpClient; auth: Auth; login: Login; offline: Offline };

/** Normalizes details the same way the API does: object or [{label, value}] → [{label, value}] strings. */
export function normalizeDetails(details?: LoginRequestDetails): Array<{ label: string; value: string }> {
  if (!details) return [];
  const pairs = Array.isArray(details)
    ? details.map((d) => [d.label, d.value] as const)
    : Object.entries(details as Record<string, unknown>);
  return pairs.map(([label, value]) => ({ label: String(label).trim(), value: String(value).trim() }));
}

const codeOf = (err: unknown): string | undefined =>
  err instanceof TouchqueAPIError ? (err.code || (err.data as { error?: string })?.error) : undefined;

/**
 * Starts an approval for `action` — never waits. Throws TouchqueRiskUnavailableError (retryable,
 * `retryAfter`, `caseCode`) when the risk check gave no verdict and the workspace refuses then;
 * the guards answer it as 503 `unavailable` with `retryAfter`.
 */
export async function start(r: Resources, action: string, opts: StartOptions): Promise<Step> {
  if (!opts?.user) throw new TouchqueConfigError('start() needs the user id (options.user)');
  const details = normalizeDetails(opts.details);
  try {
    const res = await r.login.request({
      externalUsername: opts.user,
      type: action,
      referenceId: opts.referenceId,
      clientIp: opts.ip,
      userAgent: opts.userAgent,
      details: details.length ? details : undefined,
      browserProof: opts.browserProof,
      context: opts.context,
      deviceRiskRequestId: opts.deviceRiskRequestId,
      parentCorrelationId: opts.parentCorrelationId,
      passkeyCapable: opts.passkeyCapable,
    });
    const canary = res.canary && typeof res.canary.url === 'string' ? { canary: { url: res.canary.url } } : {};
    const why = whyOf(res);
    if (res.requiresPasskey) {
      return { state: 'passkey_required', requestId: res.requestId, expiresAt: res.expiresAt, details: details.length ? details : undefined, ...canary, ...why };
    }
    return {
      state: 'waiting',
      requestId: res.requestId,
      number: res.challengeCode || undefined,
      expiresAt: res.expiresAt,
      details: details.length ? details : undefined,
      ...(res.telemetryToken && { telemetryToken: res.telemetryToken }),
      ...canary,
      ...why,
    };
  } catch (err) {
    if (!(err instanceof TouchqueAPIError)) throw err;
    const code = codeOf(err);
    const data = err.data as { retryAfter?: number; reason?: string; error?: string };
    const why = err.caseCode ? { caseCode: err.caseCode } : {};
    if (err.status === 404 && (code === 'device_not_linked' || /linked device/i.test(err.message))) {
      // No QR may be shown here: say why, so a page stops instead of polling a step it cannot finish.
      if (opts.enroll === false) return { state: 'enroll', reason: 'enrollment_off' };
      // Setup context: the QR carries the same browser as the login request above.
      return enrollStep(r, opts.user, { clientIp: opts.ip, userAgent: opts.userAgent });
    }
    if (err.status === 423) return { state: 'frozen', retryAfter: data.retryAfter, ...why };
    if (err.status === 429) return { state: 'rate_limited', retryAfter: data.retryAfter, ...why };
    if (err.status === 400 && (code === 'unknown_action' || /Invalid action type/i.test(err.message))) {
      throw new TouchqueConfigError(
        `Unknown action "${action}". Create it once with tq.actionTypes.define('${action}') or in the Dashboard (Action Types).`,
      );
    }
    if (err.status === 403) {
      const reason = code === 'blocked' ? data.reason || 'policy'
        : code === 'passkey_not_registered' || data.error === 'phishing_resistant_required' ? 'passkey_not_registered'
          : code === 'action_disabled' ? 'action_disabled'
            : code || 'blocked';
      return { state: 'blocked', reason, ...why };
    }
    throw err;
  }
}

/** The case code and plain reasons of a login request's answer, for its step. */
function whyOf(res: { caseCode?: unknown; reasons?: unknown }): Pick<Step, 'caseCode' | 'reasons'> {
  const reasons = Array.isArray(res.reasons)
    ? res.reasons.filter((r): r is RiskReason => Boolean(r) && typeof (r as RiskReason).code === 'string')
      .map((r) => ({ code: r.code, text: typeof r.text === 'string' ? r.text : '' }))
    : [];
  return {
    ...(typeof res.caseCode === 'string' && res.caseCode && { caseCode: res.caseCode }),
    ...(reasons.length && { reasons }),
  };
}

/**
 * First-time linking: a fresh QR for a user with no phone. Never unlinks a phone:
 * a secret is only re-issued when the account is confirmed NOT linked. `browser`
 * (the request's IP address and User-Agent) goes with the new QR and with its
 * renewal: the phone shows it before linking.
 */
async function enrollStep(r: Resources, user: string, browser: { clientIp?: string; userAgent?: string }): Promise<Step> {
  try {
    const gen = await r.auth.generateSecret({ externalUsername: user, ...browser });
    return { state: 'enroll', enroll: { qrCodeDataUrl: gen.qrCodeDataUrl, recoveryCodes: gen.recoveryCodes, ...qrExpiry(gen) } };
  } catch (err) {
    if (!(err instanceof TouchqueAPIError) || err.status !== 409) throw err;
    const current = await r.auth.getUser({ externalUsername: user }).catch(() => null);
    if (current && (current.used || current.deviceId)) {
      // Linked in the meantime — the caller just starts again.
      return { state: 'enroll', reason: 'already_linked' };
    }
    // A QR was issued earlier and not scanned yet: issue a new one (no device to lose).
    const reset = await r.auth.resetSecret({ externalUsername: user, ...browser });
    return { state: 'enroll', enroll: { qrCodeDataUrl: reset.qrCodeDataUrl as string, recoveryCodes: reset.recoveryCodes, ...qrExpiry(reset) } };
  }
}

const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})$/i;

/** An ISO 8601 time that parses. */
const isIsoTime = (value: unknown): value is string => typeof value === 'string' && ISO_TIME.test(value) && Number.isFinite(Date.parse(value));

/**
 * When a first-time QR stops working: the API's `expiresAt` when it is an ISO 8601
 * time, else now + `ttlMs` when that is positive, else nothing. The guard keeps a QR
 * with an expiry on screen while the page polls (see runGuard).
 */
function qrExpiry(res: { expiresAt?: unknown; ttlMs?: unknown }): { expiresAt?: string } {
  if (isIsoTime(res.expiresAt)) return { expiresAt: res.expiresAt };
  if (typeof res.ttlMs === 'number' && res.ttlMs > 0) {
    const at = new Date(Date.now() + res.ttlMs);
    if (Number.isFinite(at.getTime())) return { expiresAt: at.toISOString() };
  }
  return {};
}

/**
 * Current state of a started approval, with the request's live `expiresAt` when
 * Touchque's answer has one (a request moved to a passkey during a call gets 180 s more).
 */
export async function check(r: Resources, requestId: string): Promise<Step> {
  const s = await r.login.status(requestId);
  const map: Record<string, StepState> = { PENDING: 'waiting', CONFIRMED: 'approved', REJECTED: 'rejected', EXPIRED: 'expired' };
  const state: StepState = s.status === 'PENDING' && s.requiresPasskey ? 'passkey_required' : map[s.status] || 'waiting';
  return {
    state, requestId, ...(isIsoTime(s.expiresAt) && { expiresAt: s.expiresAt }),
    ...(state === 'approved' && s.assurance ? { assurance: s.assurance } : {}),
  };
}

export interface CompleteExpectations {
  user: string;
  action: string;
  details?: LoginRequestDetails;
  referenceId?: string;
}

/**
 * Uses an approved request exactly once and checks it is for THIS user, action and
 * transaction. Throws if it was already used, not approved, or approved for something else.
 */
export async function complete(r: Resources, requestId: string, expect: CompleteExpectations): Promise<Approval> {
  const res = await r.http.post<{
    externalUsername: string; type: string; referenceId: string | null; details: Array<{ label: string; value: string }> | null;
    confirmedVia: string | null; assurance: ApprovalAssurance | null; approvalProof: unknown;
    provisional?: boolean; revoked?: boolean; revokeReason?: 'UNDO' | 'COACHED' | null; reconfirmedAt?: string | null;
  }>(`/login/${encodeURIComponent(requestId)}/consume`, {});
  const sameUser = String(res.externalUsername).toLowerCase() === String(expect.user).toLowerCase();
  const sameDetails = detailsDigest(normalizeDetails(expect.details)) === detailsDigest(res.details || []);
  const sameRef = (res.referenceId || null) === (expect.referenceId || null);
  if (!sameUser || res.type !== expect.action || !sameDetails || !sameRef) {
    throw new TouchqueError('Touchque: this approval is for a different user, action or transaction.');
  }
  return {
    requestId,
    user: res.externalUsername,
    action: res.type,
    assurance: res.assurance,
    confirmedVia: res.confirmedVia,
    approvalProof: res.approvalProof,
    // Servers before the Vishing Shield send none of these.
    ...(res.provisional !== undefined && {
      provisional: res.provisional === true, revoked: res.revoked === true, revokeReason: res.revokeReason ?? null, reconfirmedAt: res.reconfirmedAt ?? null,
    }),
  };
}

// ─── Guard token ──────────────────────────────────────────────────────────
// The browser echoes this back while it waits. It is signed with a key derived
// from your API secret and binds the approval to one user, action and
// transaction, so it cannot be replayed for another user, amount or route.

export interface GuardTokenClaims {
  u: string; // user
  a: string; // action
  d: string; // details digest
  r: string | null; // referenceId
  st: StepState;
  rid?: string; // requestId
  n?: string; // matching number
  oc?: string; // offline challenge id
  cc?: string; // "Why?" case code, shown while waiting
  ee?: number; // first-time QR: when it expires (ms); polls keep it on screen until 15 s before
  rx?: number; // the request's expiry (ms): waiting / passkey_required polls answer it when Touchque's status has none
  exp: number; // ms
}

const b64u = (b: Buffer) => b.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64u = (s: string) => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
const tokenKey = (apiSecret: string) => crypto.createHmac('sha256', apiSecret).update('touchque-guard-token-v1').digest();

export function signGuardToken(apiSecret: string, claims: GuardTokenClaims): string {
  const body = b64u(Buffer.from(JSON.stringify(claims), 'utf8'));
  const mac = b64u(crypto.createHmac('sha256', tokenKey(apiSecret)).update(body).digest());
  return `v1.${body}.${mac}`;
}

export function verifyGuardToken(apiSecret: string, token: unknown): GuardTokenClaims | null {
  if (typeof token !== 'string' || token.length > 4096) return null;
  const [v, body, mac] = token.split('.');
  if (v !== 'v1' || !body || !mac) return null;
  const expected = crypto.createHmac('sha256', tokenKey(apiSecret)).update(body).digest();
  const given = fromB64u(mac);
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
  try {
    const claims = JSON.parse(fromB64u(body).toString('utf8')) as GuardTokenClaims;
    if (typeof claims.exp !== 'number' || claims.exp < Date.now()) return null;
    return claims;
  } catch {
    return null;
  }
}
