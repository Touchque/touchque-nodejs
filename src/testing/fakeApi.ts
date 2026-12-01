// src/testing/fakeApi.ts (tests only — not exported from the package)
// A small in-memory Touchque API with the same contract as the real one for the
// endpoints the step-up flow uses. Tests drive the "phone" with approve()/reject().

import express from 'express';
import * as crypto from 'crypto';
import type { AddressInfo } from 'net';
import type { Server } from 'http';
import { Touchque } from '../index';
import type { DevicePosture } from '../types';

// The API's checks: a scope id is 1-64 characters of
// a-z, 0-9, ".", "_", "-" (lower-cased); user names match exactly; ranges as the API.
const DEVICE_SCOPE_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const deviceScopeOf = (raw: unknown): string | null => { const id = typeof raw === 'string' ? raw.trim().toLowerCase() : ''; return DEVICE_SCOPE_ID.test(id) ? id : null; };
const deviceUserOf = (raw: unknown): string | null => (typeof raw === 'string' && raw && raw.length <= 255 ? raw : null);
const deviceText = (raw: unknown, max: number): string | null => { const t = typeof raw === 'string' ? raw.trim() : ''; return t && t.length <= max ? t : null; };

/** A healthy phone posture, like the real API's `device` on a user with a linked phone. */
const DEVICE_POSTURE: DevicePosture = {
  platform: 'ios', model: 'iPhone15,3', osVersion: '18.1', securityPatch: null, appVersion: '1.0.0', screenLock: true,
  biometrics: 'face', jailbroken: false, compromised: false, hardwareKey: true, attestation: 'apple-appattest', signed: true,
  reportedAt: '2026-10-25T10:00:00.000Z', lastSeenAt: '2026-10-25T10:00:00.000Z', linkedAt: '2026-10-20T09:00:00.000Z',
  state: 'healthy', issues: [],
};

export interface FakeRequest {
  id: string; user: string; type: string; referenceId: string | null;
  details: Array<{ label: string; value: string }> | null;
  status: 'PENDING' | 'CONFIRMED' | 'REJECTED' | 'EXPIRED';
  challengeCode?: string; requiresPasskey?: boolean; consumed: boolean; confirmedVia?: string;
  provisional?: boolean; reconfirmedAt?: string; revokedAt?: string; revokeReason?: 'UNDO' | 'COACHED';
  browserProof?: string;
  /** When it expires (ISO 8601): 30 s after it was made; escalate() extends it to 180 s, like the API. */
  expiresAt?: string;
  /** The risk level it was answered with (the status answer repeats it). */
  riskLevel?: string;
  /** The `deviceRiskRequestId` it was sent with ('' included), as the API received it. */
  deviceRiskRequestId?: string;
  /** Its `parentCorrelationId` when the API took it: one this fake parked for the same user (risk.check, a passkey step-up) in the last 10 minutes. */
  parentCorrelationId?: string | null;
  /** It was sent with `passkeyCapable: true`. */
  passkeyCapable?: boolean;
}

/** A browser made known by an approved request that carried `browserProof`. */
export interface FakeBrowser {
  user: string; thumbprint: string; label: string; createdAt: string;
  lastMfaAt: string; lastMfaMethod: string; lastSeenAt: string; lastSilentAt: string | null;
}

export interface FakeApi {
  client: Touchque;
  /** The fake's address, for a client with other options. */
  url: string;
  requests: FakeRequest[];
  linked: Set<string>;
  pendingSecrets: Set<string>;
  actions: Map<string, { critical: boolean; active: boolean }>;
  calls: Array<{ method: string; path: string; body: any }>;
  /** Silent sign-ins: browsers made known by approvals (GET /risk/browsers). */
  browsers: FakeBrowser[];
  /** The body of the last POST /risk/check, or null. */
  lastCheck: any;
  /**
   * Behaviour switches. `silent`: POST /risk/check answers prompt:false for an
   * everyday action (a critical one still asks, as does an unlinked user).
   * `secretTtlMs`: how long a first-time linking QR lives (default 5 minutes, like the API).
   * The risk check's answers, like the API's under the workspace's settings:
   * `riskLevel` (default 'low', 'medium' with `numberMatch`); `riskUnavailable`: no verdict and
   * the workspace refuses then (503 risk_unavailable on the push, the offline QR and code and
   * passkey sign-in; the silent check asks); `phoneNotAttested` (403 on the offline QR, code and
   * packs); `passkeyRequired: 'action' | 'risk'` (403 on the offline QR and code, the code with
   * reason 'passkey_required' and `blockedBy` as the API answers; 'risk' only when
   * the call says `passkeyCapable: true`, otherwise the QR keeps its number with reason
   * passkey_unavailable and the code goes through); `actionDeny`: one of the workspace's Actions
   * refuses (403 blocked, reason 'action'; the offline code: reason 'blocked', blockedBy 'action'); `passkeyStepUp`: passkey sign-in needs a step-up;
   * `riskPasskey`: the risk check asks for a passkey under assurance enforce, so a push sent with
   * `passkeyCapable: true` for a user with a passkey (`addPasskey()`) waits for it (requiresPasskey,
   * reason engine_passkey) and any other keeps number matching (reason passkey_unavailable).
   */
  opts: {
    numberMatch?: boolean; passkeyOnly?: boolean; telemetry?: boolean; canary?: boolean; silent?: boolean; frozen?: boolean; rateLimited?: boolean; blocked?: string;
    offlineCode?: string; totpCode?: string; secretTtlMs?: number; devicePacksDisabled?: boolean;
    riskLevel?: string; riskUnavailable?: boolean; phoneNotAttested?: boolean; passkeyRequired?: 'action' | 'risk'; actionDeny?: boolean; passkeyStepUp?: boolean;
    riskPasskey?: boolean;
  };
  /** Offline sign-in packs per "<lower-case user>\n<scope id>": the next index, revoked, the uses reported. */
  devicePacks: Map<string, FakeDevicePack>;
  /** Passkeys by credential id (`response.id` of a passkey sign-in) → their user; `addPasskey()` adds one. */
  passkeys: Map<string, string>;
  /** Correlation ids answered by POST /risk/check and passkey step-ups → { user, at }: a push may name one as its parent within 10 minutes. */
  parked: Map<string, { user: string; at: number }>;
  /** A passkey for `user` (credential id `cred-<user>` unless given), for POST /webauthn/authenticate/primary/verify. */
  addPasskey(user: string, credentialId?: string): string;
  approve(id?: string, via?: string, extra?: { provisional?: boolean }): void;
  reject(id?: string): void;
  /** Vishing Shield: the phone tap moved the request to a passkey (still PENDING), open 180 s more for the ceremony. */
  escalate(id?: string): void;
  revoke(id?: string, reason?: 'UNDO' | 'COACHED'): void;
  reconfirm(id?: string): void;
  close(): Promise<void>;
}

/** One person's offline sign-in packs on one device, like the API's offline_device_scopes row. */
export interface FakeDevicePack {
  nextIndex: number; epoch: string; revoked: boolean; used: Array<{ index: number; at: string }>;
}

const DEVICE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
/** The fake's code of offline sign-in slot `index`, the same as the shared fake's devicePackCode(). */
export function devicePackCode(index: number): string {
  return `ABCDEFGH${DEVICE_ALPHABET[index % 32]}${DEVICE_ALPHABET[Math.floor(index / 32) % 32]}`;
}

const toPairs = (d: any) => (!d ? null : Array.isArray(d) ? d : Object.entries(d).map(([label, value]) => ({ label, value: String(value) })));
const b64u = (buf: Buffer) => buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

// RFC 7638 thumbprint of the proof's key, like the API (object or base64url JSON
// string). The fake does not check the signature; an unreadable proof gets a
// stable stand-in so tests can still tell browsers apart.
function browserThumbprint(proof: unknown): string {
  try {
    const p = typeof proof === 'string' ? JSON.parse(Buffer.from(proof, 'base64url').toString('utf8')) : proof;
    const { crv, kty, x, y } = (p as { jwk: Record<string, unknown> }).jwk;
    if (typeof x !== 'string' || typeof y !== 'string') throw new Error('no key');
    return b64u(crypto.createHash('sha256').update(JSON.stringify({ crv, kty, x, y })).digest());
  } catch {
    return b64u(crypto.createHash('sha256').update(typeof proof === 'string' ? proof : JSON.stringify(proof)).digest());
  }
}
// The engine's English texts for the reason codes the fake answers with.
const REASON_TEXT: Record<string, string> = {
  known_browser: 'This browser proved its device-bound key',
  recent_approval: 'Approved on the phone in this browser 3 h ago',
  same_phone: 'The same phone approved this browser',
  familiar_network: 'Country and network seen in earlier approved sign-ins',
  no_risk_signal: 'No risk signal',
  no_browser_key: 'No device-bound browser key was presented',
  new_browser: 'This browser has not been approved on the phone for this account',
  critical_action: 'The action is critical',
  passkey_required: 'The workspace requires a passkey for this action',
  number_match_requested: 'The risk check asked for number matching',
  phone_not_linked: 'No phone is linked to this account',
  checks_incomplete: 'The risk check could not finish',
  engine_passkey: 'The risk check asked for a passkey',
  passkey_unavailable: 'The risk check asked for a passkey, which cannot be used here',
};
const reasons = (...codes: string[]) => codes.map((code) => ({ code, text: REASON_TEXT[code] }));
// What the API answers for the new contract fields (riskLevel, correlation ids, the refusals).
const PARENT_ID = /^[A-Za-z0-9._:-]{8,128}$/;
const PARK_MS = 10 * 60 * 1000;
const RISK_UNAVAILABLE = { code: 'risk_unavailable', error: 'risk_unavailable', message: 'The risk check is unavailable; try again shortly.', retryAfter: 30, caseCode: 'REF-USE' };
const ACTION_DENY = { code: 'blocked', reason: 'action', error: 'blocked', caseCode: 'REF-USE' };
const PHONE_NOT_ATTESTED = { code: 'phone_not_attested', error: 'phone_not_attested', message: 'This workspace accepts only an attested phone here.' };
const passkeyRequiredBody = (reason: string) => ({ code: 'passkey_required', reason, error: 'passkey_required', message: 'Approve this with a passkey; offline codes are not accepted for it.', caseCode: 'REF-USE' });

// POST /offline/totp/verify answers its refusals as the API does: reason stays the code and
// blockedBy names what refused it ('action' | 'risk').
const TOTP_ACTION_DENY = { approved: false, reason: 'blocked', blockedBy: 'action', action: 'fake-deny', caseCode: 'REF-USE' };
const totpPasskeyRequiredBody = (blockedBy: string) => ({ approved: false, code: 'passkey_required', reason: 'passkey_required', blockedBy, message: 'Approve this with a passkey; offline codes are not accepted for it.', caseCode: 'REF-USE' });

export async function startFakeApi(): Promise<FakeApi> {
  const app = express();
  app.use(express.json());
  const api = {
    requests: [] as FakeRequest[],
    linked: new Set<string>(),
    pendingSecrets: new Set<string>(),
    actions: new Map([['LOGIN', { critical: false, active: true }], ['SEND_MONEY', { critical: true, active: true }], ['PASSKEY_ENROLL', { critical: true, active: true }]]),
    calls: [] as Array<{ method: string; path: string; body: any }>,
    opts: {} as FakeApi['opts'],
    challenges: new Map<string, { user: string; type: string; used: boolean; requestId?: string }>(),
    devicePacks: new Map<string, FakeDevicePack>(),
    browsers: [] as FakeBrowser[],
    lastCheck: null as any,
    passkeys: new Map<string, string>(),
    parked: new Map<string, { user: string; at: number }>(),
    primaryAttempts: new Map<string, string | null>(),
  };
  const riskLevelOf = () => api.opts.riskLevel || (api.opts.numberMatch ? 'medium' : 'low');
  // Under assurance enforce a passkey is asked only where the caller can run it (passkeyCapable) and the user has one.
  const passkeyAsked = (b: any, user: string) => b.passkeyCapable === true && [...api.passkeys.values()].includes(user);
  // Offline QR and code: passkeyRequired 'risk' refuses only a passkey-capable call; any other value always.
  const offlinePasskeyRefusal = (b: any) => Boolean(api.opts.passkeyRequired) && (api.opts.passkeyRequired !== 'risk' || b.passkeyCapable === true);
  // Its own counter, so request and challenge ids number as they did before.
  let riskSeq = 0;
  // Like the API: a correlation id it answered is parked for the user for 10 minutes.
  const park = (user: string) => {
    const id = `00000000-0000-4000-c000-${String(++riskSeq).padStart(12, '0')}`;
    api.parked.set(id, { user, at: Date.now() });
    return id;
  };
  // A partner's parentCorrelationId counts only when it is one parked for the same user; otherwise it is ignored.
  const parentOf = (raw: unknown, user: string) => {
    if (typeof raw !== 'string' || !PARENT_ID.test(raw)) return null;
    const p = api.parked.get(raw);
    return p && p.user === user && Date.now() - p.at <= PARK_MS ? raw : null;
  };
  // Like the API: only a real second factor makes a browser known (a confirmed push that is not provisional, a passkey).
  const rememberBrowser = (r: FakeRequest) => {
    if (!r.browserProof || r.status !== 'CONFIRMED' || r.provisional) return;
    const thumbprint = browserThumbprint(r.browserProof);
    const now = new Date().toISOString();
    const lastMfaMethod = r.confirmedVia === 'WEBAUTHN' ? 'passkey' : 'push';
    const known = api.browsers.find((x) => x.user === r.user && x.thumbprint === thumbprint);
    if (known) Object.assign(known, { lastMfaAt: now, lastMfaMethod, lastSeenAt: now });
    else api.browsers.push({ user: r.user, thumbprint, label: 'Browser', createdAt: now, lastMfaAt: now, lastMfaMethod, lastSeenAt: now, lastSilentAt: null });
  };
  let seq = 0;
  app.use((req, res, next) => {
    api.calls.push({ method: req.method, path: req.path, body: req.body });
    if (!req.get('x-api-key') || !req.get('x-signature') || !req.get('x-nonce')) return res.status(401).json({ error: 'unsigned' });
    next();
  });

  app.post('/login/request', (req, res) => {
    const { externalUsername: user, type, referenceId = null, details } = req.body;
    // Like the API: requestedBy is for Touchque's own platform only (this fake is a partner's workspace); riskPolicy is ignored.
    if (req.body.requestedBy !== undefined) return res.status(400).json({ code: 'requested_by_not_allowed', error: 'requestedBy is accepted only from the platform organization' });
    if (!api.linked.has(user)) return res.status(404).json({ code: 'device_not_linked', error: 'No linked device found for this user' });
    // "Why?": every decision names a case code (refusals: REF-USE, pushes: K7P-2QX).
    if (api.opts.frozen) return res.status(423).json({ code: 'frozen', error: 'frozen', retryAfter: 900, caseCode: 'REF-USE' });
    if (api.opts.rateLimited) return res.status(429).json({ code: 'rate_limited', error: 'too_many_login_requests', retryAfter: 60, caseCode: 'REF-USE' });
    const action = api.actions.get(type);
    if (!action) return res.status(400).json({ code: 'unknown_action', error: `Invalid action type: ${type}` });
    if (api.opts.riskUnavailable) return res.status(503).set('Retry-After', '30').json(RISK_UNAVAILABLE);
    if (api.opts.actionDeny) return res.status(403).json(ACTION_DENY);
    if (api.opts.blocked) return res.status(403).json({ code: 'blocked', reason: api.opts.blocked, error: 'blocked', caseCode: 'REF-USE' });
    if (action.critical && api.requests.some((x) => x.user === user && x.status === 'CONFIRMED' && x.provisional && !x.reconfirmedAt && !x.revokedAt)) {
      return res.status(403).json({ code: 'blocked', reason: 'provisional', error: 'blocked', caseCode: 'REF-USE' });
    }
    const r: FakeRequest = {
      id: `00000000-0000-4000-8000-${String(++seq).padStart(12, '0')}`, user, type, referenceId, details: toPairs(details),
      status: 'PENDING', consumed: false,
      challengeCode: api.opts.passkeyOnly || (api.opts.riskPasskey && passkeyAsked(req.body, user)) ? undefined
        : (api.opts.numberMatch || api.opts.riskPasskey || action.critical ? '47' : undefined),
      requiresPasskey: api.opts.passkeyOnly || (api.opts.riskPasskey && passkeyAsked(req.body, user)) || undefined,
      browserProof: req.body.browserProof || undefined,
      expiresAt: new Date(Date.now() + 30000).toISOString(),
      riskLevel: riskLevelOf(),
      ...(typeof req.body.deviceRiskRequestId === 'string' && { deviceRiskRequestId: req.body.deviceRiskRequestId }),
      parentCorrelationId: parentOf(req.body.parentCorrelationId, user),
      passkeyCapable: req.body.passkeyCapable === true,
    };
    api.requests.push(r);
    const why = [
      ...(r.requiresPasskey ? [api.opts.passkeyOnly ? 'passkey_required' : 'engine_passkey'] : []), ...(action.critical ? ['critical_action'] : []),
      ...(api.opts.numberMatch ? ['number_match_requested'] : []), ...(api.opts.riskPasskey && !r.requiresPasskey ? ['passkey_unavailable'] : []),
    ];
    res.json({
      message: 'Request sent', requestId: r.id, challengeCode: r.challengeCode, expiresAt: r.expiresAt, requiresPasskey: r.requiresPasskey,
      caseCode: 'K7P-2QX', ...(why.length && { reasons: reasons(...why) }), riskLevel: r.riskLevel,
      ...(api.opts.telemetry && { telemetryToken: 'tt_test' }),
      ...(api.opts.canary && { canary: { url: `http://127.0.0.1:1/c/canary-${r.id}.gif` } }),
    });
  });
  const shieldFields = (r: FakeRequest) => ({
    provisional: Boolean(r.provisional), reconfirmedAt: r.reconfirmedAt || null, revoked: Boolean(r.revokedAt), revokeReason: r.revokeReason || null,
  });

  app.get('/login/status/:id', (req, res) => {
    const r = api.requests.find((x) => x.id === req.params.id);
    if (!r) return res.status(404).json({ code: 'not_found' });
    res.json({
      status: r.status, externalUsername: r.user, type: r.type, referenceId: r.referenceId, details: r.details, consumed: r.consumed,
      requiresPasskey: r.requiresPasskey, confirmedVia: r.confirmedVia || null,
      assurance: r.status === 'CONFIRMED' ? { phishingResistant: r.confirmedVia === 'WEBAUTHN', method: r.confirmedVia === 'WEBAUTHN' ? 'passkey' : 'push' } : null,
      // The request's live expiry, as the API answers it (a Vishing Shield escalation extends it).
      ...(r.expiresAt && { expiresAt: r.expiresAt }),
      ...(r.riskLevel && { riskLevel: r.riskLevel }),
      ...shieldFields(r),
    });
  });

  app.post('/login/:id/consume', (req, res) => {
    const r = api.requests.find((x) => x.id === req.params.id);
    if (!r) return res.status(404).json({ code: 'not_found' });
    if (r.status !== 'CONFIRMED') return res.status(409).json({ code: r.status === 'REJECTED' ? 'rejected' : r.status === 'EXPIRED' ? 'expired' : 'not_approved' });
    if (r.consumed) return res.status(409).json({ code: 'already_used' });
    if (r.revokedAt) return res.status(409).json({ code: 'revoked' });
    r.consumed = true;
    res.json({
      consumed: true, requestId: r.id, externalUsername: r.user, type: r.type, referenceId: r.referenceId, details: r.details,
      confirmedVia: r.confirmedVia, assurance: { phishingResistant: r.confirmedVia === 'WEBAUTHN', method: r.confirmedVia === 'WEBAUTHN' ? 'passkey' : 'push' }, approvalProof: null,
      ...shieldFields(r),
    });
  });

  // Silent sign-ins. Sends nothing to the phone; never 404 for an unknown user (that would reveal who has 2FA).
  app.post('/risk/check', (req, res) => {
    const b = req.body || {};
    api.lastCheck = b;
    if (typeof b.externalUsername !== 'string' || !b.externalUsername) return res.status(400).json({ code: 'invalid_request', error: 'externalUsername is required' });
    if (api.opts.rateLimited) return res.status(429).json({ code: 'rate_limited', error: 'too_many_login_requests', retryAfter: 60 });
    // Every answer names the check (correlationId), parked for the user: the push that follows may name it as its parent.
    const correlationId = park(b.externalUsername);
    const ask = (assurance: string, ...codes: string[]) => res.json({ prompt: true, reasons: reasons(...codes), assurance, silentMode: 'enforce', caseCode: 'CHK-2QX', correlationId });
    if (!api.linked.has(b.externalUsername)) return ask('normal', 'phone_not_linked');
    // No verdict: the silent check asks, whatever the workspace's riskCheckUnavailable.
    if (api.opts.riskUnavailable) return ask('normal', 'checks_incomplete');
    if (api.actions.get(b.type || 'LOGIN')?.critical) return ask('normal', 'critical_action');
    if (api.opts.silent) {
      return res.json({
        prompt: false, reasons: reasons('known_browser', 'recent_approval', 'same_phone', 'familiar_network', 'no_risk_signal'), assurance: 'high', silentMode: 'enforce',
        caseCode: 'CHK-2QX', correlationId,
      });
    }
    return ask('normal', b.browserProof ? 'new_browser' : 'no_browser_key');
  });
  const browserView = ({ user, ...rest }: FakeBrowser) => rest;
  app.get('/risk/browsers', (req, res) => {
    const user = typeof req.query.externalUsername === 'string' ? req.query.externalUsername : '';
    if (!user) return res.status(400).json({ code: 'invalid_request', error: 'externalUsername is required' });
    res.json({ browsers: api.browsers.filter((x) => x.user === user).map(browserView) });
  });
  app.post('/risk/browsers/forget', (req, res) => {
    const b = req.body || {};
    if (typeof b.externalUsername !== 'string' || !b.externalUsername) return res.status(400).json({ code: 'invalid_request', error: 'externalUsername is required' });
    const gone = (x: FakeBrowser) => x.user === b.externalUsername && (!b.thumbprint || x.thumbprint === b.thumbprint);
    const forgotten = api.browsers.filter(gone).length;
    api.browsers = api.browsers.filter((x) => !gone(x));
    res.json({ forgotten });
  });

  // Like the API: a user with a linked phone needs an approved PASSKEY_ENROLL first, used once.
  const usedEnrollApprovals = new Set<string>();
  app.post('/webauthn/register/options', (req, res) => {
    const { externalUsername: user, approvalRequestId } = req.body;
    if (api.linked.has(user)) {
      if (!approvalRequestId) return res.status(403).json({ code: 'enrollment_approval_required', error: 'enrollment_approval_required', action: 'PASSKEY_ENROLL' });
      const r = api.requests.find((x) => x.id === approvalRequestId);
      if (!r || r.user !== user || r.type !== 'PASSKEY_ENROLL' || r.status !== 'CONFIRMED') return res.status(403).json({ code: 'enrollment_approval_invalid', error: 'enrollment_approval_invalid' });
      if (usedEnrollApprovals.has(r.id)) return res.status(403).json({ code: 'enrollment_approval_used', error: 'enrollment_approval_used' });
      usedEnrollApprovals.add(r.id);
    }
    res.json({ challenge: 'reg-challenge', rp: { id: 'example.com', name: 'Example' }, user: { name: user } });
  });

  // A first-time linking QR lives 5 minutes, like the API's; opts.secretTtlMs shortens it.
  const secretExpiry = () => {
    const ttlMs = Number.isFinite(api.opts.secretTtlMs) ? api.opts.secretTtlMs as number : 300000;
    return { expiresAt: new Date(Date.now() + ttlMs).toISOString(), ttlMs };
  };
  app.post('/auth/generate-secret', (req, res) => {
    const user = req.body.externalUsername;
    if (api.linked.has(user)) return res.status(409).json({ error: 'already linked' });
    if (api.pendingSecrets.has(user)) return res.status(409).json({ error: 'Secret already generated' });
    api.pendingSecrets.add(user);
    res.json({ secret: 'S', qrCodeDataUrl: `data:image/png;base64,QR-${user}`, externalUsername: user, ...secretExpiry(), recoveryCodes: ['r1'] });
  });
  app.post('/auth/secret/reset', (req, res) => {
    const user = req.body.externalUsername;
    api.linked.delete(user);
    api.pendingSecrets.add(user);
    res.json({ success: true, secret: 'S2', qrCodeDataUrl: `data:image/png;base64,QR2-${user}`, externalUsername: user, ...secretExpiry(), recoveryCodes: ['r2'] });
  });
  app.get('/users/:u', (req, res) => {
    const u = req.params.u;
    if (!api.linked.has(u) && !api.pendingSecrets.has(u)) return res.status(404).json({ error: 'not found' });
    res.json({ externalUsername: u, deviceId: api.linked.has(u) ? 'dev-1' : null, used: api.linked.has(u), frozen: false, device: api.linked.has(u) ? DEVICE_POSTURE : null });
  });

  // Like the real API: a QR that follows a push is tied to it. A request the phone REJECTED kills the QR
  // (none is issued, a code is refused), and a push with number matching makes the QR show the same number.
  // qrFormat 'compact' answers a compact QR ('TQ3:...'), the default 'standard' a 'TQ2.' one, and the
  // answer says which; includeQrTerminal: true adds qrTerminal (a small Unicode half-block drawing).
  // The QR is a sign-in like a push (the risk-fit contract): the workspace's refusals come first,
  // then the answer names its case code, the reasons for a number and the risk level.
  app.post('/offline/challenge', (req, res) => {
    const { qrFormat = 'standard', includeQrTerminal } = req.body;
    if (qrFormat !== 'standard' && qrFormat !== 'compact') return res.status(400).json({ error: 'qrFormat must be "standard" or "compact"' });
    const linked = req.body.requestId ? api.requests.find((x) => x.id === req.body.requestId) : undefined;
    if (req.body.requestId && !linked) return res.status(404).json({ error: 'request_not_found' });
    if (linked?.status === 'REJECTED') return res.status(409).json({ error: 'request_rejected' });
    if (linked?.requiresPasskey) return res.status(403).json({ error: 'passkey_required', reason: 'passkey_required' });
    if (api.opts.phoneNotAttested) return res.status(403).json(PHONE_NOT_ATTESTED);
    if (api.opts.riskUnavailable) return res.status(503).set('Retry-After', '30').json(RISK_UNAVAILABLE);
    if (api.opts.actionDeny) return res.status(403).json(ACTION_DENY);
    if (offlinePasskeyRefusal(req.body)) return res.status(403).json(passkeyRequiredBody(api.opts.passkeyRequired as string));
    const id = `ch-${++seq}`;
    api.challenges.set(id, { user: req.body.externalUsername, type: req.body.type, used: false, requestId: linked?.id });
    const critical = Boolean(api.actions.get(req.body.type)?.critical);
    // A passkey the call cannot run (no passkeyCapable): the QR keeps a number instead.
    const passkeyUnavailable = api.opts.passkeyRequired === 'risk';
    const challengeCode = linked?.challengeCode || (req.body.requireNumberMatch === true || passkeyUnavailable ? '47' : undefined);
    const why = [...(critical ? ['critical_action'] : []), ...(api.opts.numberMatch ? ['number_match_requested'] : []), ...(passkeyUnavailable ? ['passkey_unavailable'] : [])];
    res.json({
      challengeId: id, qr: qrFormat === 'compact' ? 'TQ3:X' : 'TQ2.x', qrFormat, qrDataUrl: 'data:image/png;base64,OFFLINE',
      ...(includeQrTerminal === true && { qrTerminal: '█▀▀▀█\n█ ▄ █\n▀▀▀▀▀' }),
      expiresAt: 'soon', expiresInSeconds: 120, totpAvailable: true, ...(challengeCode && { challengeCode }),
      caseCode: 'QRC-2QX', ...(challengeCode && why.length && { reasons: reasons(...why) }), riskLevel: riskLevelOf(),
    });
  });
  app.post('/offline/verify', (req, res) => {
    const ch = api.challenges.get(req.body.challengeId);
    if (!ch) return res.status(404).json({ approved: false, reason: 'unknown_challenge' });
    if (ch.used) return res.status(410).json({ approved: false, reason: 'used' });
    if (ch.requestId && api.requests.find((x) => x.id === ch.requestId)?.status === 'REJECTED') return res.status(410).json({ approved: false, reason: 'request_rejected' });
    if (ch.requestId && api.requests.find((x) => x.id === ch.requestId)?.requiresPasskey) return res.status(403).json({ approved: false, reason: 'passkey_required' });
    if (req.body.code !== (api.opts.offlineCode || 'ABCD123')) return res.status(401).json({ approved: false, reason: 'invalid_code', attemptsLeft: 4 });
    ch.used = true;
    res.json({ approved: true, challengeId: req.body.challengeId, externalUsername: ch.user, type: ch.type });
  });
  // Offline sign-in packs, like the shared fake (testing/fake-touchque-api.mjs) and the API but with a
  // cheap KDF (the answer's kdf says 1,000 iterations): the code of slot i is devicePackCode(i).
  // opts.devicePacksDisabled refuses with 403; a revoked device answers 409 scope_revoked.
  app.post('/offline/device-packs', (req, res) => {
    const b = req.body || {};
    if (api.opts.devicePacksDisabled) return res.status(403).json({ error: 'offline_device_packs_disabled' });
    if (api.opts.phoneNotAttested) return res.status(403).json(PHONE_NOT_ATTESTED);
    const user = deviceUserOf(b.externalUsername);
    const scopeId = deviceScopeOf(b.scope && b.scope.id);
    const name = deviceText(b.scope && b.scope.name, 80);
    const account = deviceText(b.account, 255);
    const count = b.count === undefined ? 10 : b.count;
    const days = b.validDays === undefined ? 14 : b.validDays;
    if (!user) return res.status(400).json({ error: 'externalUsername is required' });
    if (!scopeId || !name) return res.status(400).json({ error: 'scope: { id, name } is required' });
    if (!account) return res.status(400).json({ error: 'account is required' });
    if (!Number.isInteger(count) || count < 1 || count > 20) return res.status(400).json({ error: 'count must be 1 to 20' });
    if (!Number.isInteger(days) || days < 1 || days > 30) return res.status(400).json({ error: 'validDays must be 1 to 30' });
    if (!api.linked.has(user)) return res.status(404).json({ error: 'no_linked_device' });
    const key = `${user}\n${scopeId}`;
    const row = api.devicePacks.get(key) || { nextIndex: 1, epoch: '0123456789abcdef', revoked: false, used: [] };
    if (row.revoked) return res.status(409).json({ error: 'scope_revoked' });
    const first = row.nextIndex;
    row.nextIndex += count;
    api.devicePacks.set(key, row);
    const slots: Array<{ index: number; salt: string; digest: string; qr: string; qrTerminal: string }> = [];
    for (let index = first; index < first + count; index++) {
      const salt = crypto.randomBytes(16);
      const digest = crypto.pbkdf2Sync(devicePackCode(index), Buffer.concat([salt, Buffer.from(`:${index}`)]), 1000, 16, 'sha256');
      slots.push({ index, salt: salt.toString('base64'), digest: digest.toString('base64'), qr: `TQ4:SLOT${index}`, qrTerminal: '█▀▀█\n█▄▄█' });
    }
    res.json({
      scope: { id: scopeId, name, epoch: row.epoch }, account,
      validUntil: new Date(Date.now() + days * 86400000).toISOString(), codeLength: 10,
      kdf: { name: 'pbkdf2-sha256', iterations: 1000, length: 16 }, slots,
    });
  });
  app.post('/offline/device-packs/revoke', (req, res) => {
    const b = req.body || {};
    const wanted = deviceScopeOf(b.scopeId !== undefined ? b.scopeId : b.scope && b.scope.id);
    if (!wanted) return res.status(400).json({ error: 'scopeId is required' });
    const only = b.externalUsername === undefined ? null : deviceUserOf(b.externalUsername);
    if (b.externalUsername !== undefined && !only) return res.status(400).json({ error: 'externalUsername must be a user name' });
    let revoked = 0;
    for (const [key, row] of api.devicePacks) {
      const [user, scopeId] = key.split('\n');
      if (scopeId === wanted && (!only || user === only) && !row.revoked) { row.revoked = true; revoked++; }
    }
    res.json({ revoked });
  });
  app.post('/offline/device-packs/report', (req, res) => {
    const b = req.body || {};
    const scopeId = deviceScopeOf(b.scopeId !== undefined ? b.scopeId : b.scope && b.scope.id);
    const user = deviceUserOf(b.externalUsername);
    if (!scopeId || !user) return res.status(400).json({ error: 'scopeId and externalUsername are required' });
    if (!Array.isArray(b.used) || !b.used.length || b.used.length > 100) return res.status(400).json({ error: 'used: 1 to 100 slots' });
    const row = api.devicePacks.get(`${user}\n${scopeId}`);
    if (!row) return res.status(404).json({ error: 'unknown_scope' });
    const now = Date.now();
    const seen = new Set<number>();
    const used = b.used.filter((u: any) => {
      const at = u && typeof u.at === 'string' ? Date.parse(u.at) : NaN;
      const ok = u && Number.isInteger(u.index) && u.index >= 1 && u.index < row.nextIndex && !seen.has(u.index)
        && Number.isFinite(at) && at <= now + 5 * 60000 && at >= now - 60 * 86400000;
      if (ok) seen.add(u.index);
      return ok;
    });
    row.used.push(...used);
    res.json({ recorded: used.length, ignored: b.used.length - used.length });
  });
  app.post('/offline/totp/verify', (req, res) => {
    if (req.body.requestId && api.requests.find((x) => x.id === req.body.requestId)?.status === 'REJECTED') return res.status(410).json({ approved: false, reason: 'request_rejected' });
    if (api.opts.phoneNotAttested) return res.status(403).json({ approved: false, ...PHONE_NOT_ATTESTED });
    if (req.body.code !== (api.opts.totpCode || '123456')) return res.status(401).json({ approved: false, reason: 'invalid_code' });
    // A right code is still a sign-in: the workspace's refusals and the risk check decide first.
    if (api.opts.riskUnavailable) return res.status(503).set('Retry-After', '30').json(RISK_UNAVAILABLE);
    if (api.opts.actionDeny) return res.status(403).json(TOTP_ACTION_DENY);
    if (offlinePasskeyRefusal(req.body)) return res.status(403).json(totpPasskeyRequiredBody(api.opts.passkeyRequired as string));
    res.json({ approved: true, externalUsername: req.body.externalUsername, caseCode: 'TTP-2QX', riskLevel: riskLevelOf() });
  });

  // Passwordless (passkey) sign-in, like the API without the ceremony: an attempt is used once, the
  // passkey (`response.id`) must be one of addPasskey()'s, for the attempt's user when it names one.
  // The risk check passes it (a CONFIRMED request) or asks for a step-up (`passkeyStepUp`), whose
  // correlationId is parked for the user like a risk.check's.
  app.post('/webauthn/authenticate/primary/options', (req, res) => {
    const user = typeof req.body.externalUsername === 'string' && req.body.externalUsername ? req.body.externalUsername : null;
    const attemptId = `00000000-0000-4000-d000-${String(++riskSeq).padStart(12, '0')}`;
    api.primaryAttempts.set(attemptId, user);
    res.json({ attemptId, options: { challenge: `primary-${attemptId}`, rpId: 'example.com', allowCredentials: [], userVerification: 'preferred' } });
  });
  app.post('/webauthn/authenticate/primary/verify', (req, res) => {
    const { attemptId, response } = req.body;
    if (!attemptId || !response) return res.status(400).json({ error: 'attemptId and response are required' });
    if (!api.primaryAttempts.has(attemptId)) return res.status(400).json({ error: 'Login session not found or expired. Please restart.' });
    const wanted = api.primaryAttempts.get(attemptId);
    api.primaryAttempts.delete(attemptId);
    const user = api.passkeys.get(String(response.id));
    if (!user || (wanted && user !== wanted)) return res.status(404).json({ error: 'This credential is not registered for this user' });
    if (api.opts.riskUnavailable) return res.status(503).set('Retry-After', '30').json(RISK_UNAVAILABLE);
    if (api.opts.actionDeny) return res.status(403).json(ACTION_DENY);
    if (api.opts.passkeyStepUp) {
      return res.json({
        success: false, requiresStepUp: true, externalUsername: user, riskScore: 0.5, riskLevel: api.opts.riskLevel || 'medium',
        correlationId: park(user), caseCode: 'PKY-2QX', reasons: reasons('number_match_requested'),
      });
    }
    const r: FakeRequest = {
      id: `00000000-0000-4000-8000-${String(++seq).padStart(12, '0')}`, user, type: 'LOGIN', referenceId: null, details: null,
      status: 'CONFIRMED', consumed: false, confirmedVia: 'WEBAUTHN_PRIMARY', riskLevel: riskLevelOf(),
    };
    api.requests.push(r);
    res.json({
      success: true, requestId: r.id, externalUsername: user, riskScore: 0, riskLevel: r.riskLevel, caseCode: 'PKY-2QX',
      userVerified: true, credentialDeviceType: 'multiDevice', credentialBackedUp: true,
    });
  });

  const server: Server = await new Promise((resolve) => { const s = app.listen(0, '127.0.0.1', () => resolve(s)); });
  const { port } = server.address() as AddressInfo;
  const client = new Touchque({ apiKey: 'tq_test_key', apiSecret: 'test_secret', baseUrl: `http://127.0.0.1:${port}` });
  const pick = (id?: string) => (id ? api.requests.find((r) => r.id === id) : api.requests[api.requests.length - 1])!;

  return Object.assign(api, {
    client,
    url: `http://127.0.0.1:${port}`,
    approve(id?: string, via = 'DEVICE', extra: { provisional?: boolean } = {}) {
      const r = pick(id); r.status = 'CONFIRMED'; r.confirmedVia = via; r.provisional = Boolean(extra.provisional);
      rememberBrowser(r);
    },
    reject(id?: string) { pick(id).status = 'REJECTED'; },
    addPasskey(user: string, credentialId = `cred-${user}`) { api.passkeys.set(credentialId, user); return credentialId; },
    // Like the API: an approval escalated to a passkey stays open 180 s for the ceremony.
    escalate(id?: string) { const r = pick(id); r.requiresPasskey = true; r.challengeCode = undefined; r.expiresAt = new Date(Date.now() + 180000).toISOString(); },
    revoke(id?: string, reason: 'UNDO' | 'COACHED' = 'COACHED') { const r = pick(id); r.revokedAt = new Date().toISOString(); r.revokeReason = reason; },
    reconfirm(id?: string) { pick(id).reconfirmedAt = new Date().toISOString(); },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  });
}
