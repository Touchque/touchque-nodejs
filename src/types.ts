// src/types.ts
// All TypeScript types and interfaces for the Touchque Node.js SDK

import type { SafeTxTarget, SafeDisplayRow } from './safeGuard';

export interface TouchqueConfig {
  /** Your Touchque API key (starts with `tq_`) */
  apiKey: string;
  /** Your Touchque API secret */
  apiSecret: string;
  /**
   * Optional base URL override (default: https://api.touchque.com, or the
   * TQ_API_URL environment variable). Must be `https://` unless it
   * points at localhost — the SDK refuses plaintext `http://` to any other
   * host so the API key / signature are never sent in the clear.
   */
  baseUrl?: string;
  /** Request timeout in ms (default: 10000) */
  timeout?: number;
  /**
   * Where the SDK reports its own problems: a misconfigured guard, an
   * onChallenge callback that threw, a relay mounted without getLoginUser.
   * Default: nothing is logged. Pass `console`, or your logger (pino,
   * winston: anything with `warn` and `error`). Messages carry an error's
   * class, code and message, never a request, token or user's data.
   */
  logger?: TouchqueLogger;
  /** `true`: log to `console` when no `logger` is given (local development). */
  debug?: boolean;
  /**
   * Your own request id for the current call, sent as `X-Request-Id` so Touchque's
   * error reports and your logs share one id. Called once per API request; return
   * your incoming request's id (1-64 of `A-Z a-z 0-9 . _ -`). When it is absent,
   * returns nothing or returns an invalid id, the SDK sends `rq_` and 16 random characters.
   */
  requestId?: () => string | null | undefined;
}

/** What the SDK logs through: `console`, or any logger with `warn` and `error`. */
export interface TouchqueLogger {
  warn(message: string): void;
  error(message: string): void;
}

// ─── Auth Resource ───────────────────────────────────────────────

export interface GenerateSecretOptions {
  /** The user's unique identifier in YOUR system (email, userId, etc.) */
  externalUsername: string;
  /**
   * The IP address of the browser asking for the QR, as for a login request.
   * Touchque records it with the new secret (never in the QR), and the phone
   * shows where the QR was asked for before it links: see {@link SetupContext}.
   * Sent only when given (not empty).
   */
  clientIp?: string;
  /** The User-Agent of that browser (the phone shows its browser and device). Sent only when given (not empty). */
  userAgent?: string;
}

export interface GenerateSecretResponse {
  /** New setup secret — show to user once (e.g. as QR code) */
  secret: string;
  externalUsername: string;
  /** ISO string of when this secret expires if not used */
  expiresAt: string;
  ttlMs: number;
  /**
   * A ready-to-render `data:image/png;base64,...` QR code encoding `secret`
   * for the Touchque mobile app to scan. Show this directly in an `<img>`
   * src — no client-side QR generation needed.
   */
  qrCodeDataUrl: string;
  /**
   * 10 one-time recovery codes to be shown to the user.
   * If the user loses their device, they can use one of these codes to bypass 2FA.
   */
  recoveryCodes: string[];
}

export interface UnlinkSecretOptions {
  externalUsername: string;
}

export interface UnlinkSecretResponse {
  success: boolean;
  externalUsername: string;
  message: string;
}

export interface ValidateSecretOptions {
  secret: string;
}

export interface ValidateSecretResponse {
  valid: boolean;
  externalUsername?: string;
  integrationId?: string;
  integration?: {
    companyName: string;
    icon: string;
    color: string;
  };
  message?: string;
  reason?: string;
  usedAt?: string;
  expiredAt?: string;
  /**
   * Where the QR was asked for, as the phone shows it before linking; null when
   * Touchque has none (an older QR, a server before setup context, or no IP
   * address or User-Agent named). `validateSecret` always sets it, read leniently
   * (see `parseSetupContext`).
   */
  setupContext?: SetupContext | null;
}

/**
 * 2FA setup context: where a first-time linking QR was asked for, recorded by
 * Touchque from the request that asked for it (`clientIp`, `userAgent` on
 * `generateSecret`), never put in the QR. The phone shows it before linking, so
 * someone tricked into scanning another person's QR sees that person's city and
 * device. Any field may be null.
 */
export interface SetupContext {
  /** The IP address the QR was asked from, or null (none named, or one the phone does not show). */
  ip: string | null;
  /** Where that IP address is, or null when unknown. */
  location: SetupLocation | null;
  /** The browser and device from the User-Agent, or null. */
  device: SetupDevice | null;
  /** When the QR was asked for: ISO 8601, as Touchque sent it (null only if the answer had no such string). */
  requestedAt: string | null;
  /** True when that place is far from the phone, false when it is not, null when unknown. */
  farFromPhone: boolean | null;
}

/** The place of a {@link SetupContext}'s IP address (GeoIP). */
export interface SetupLocation {
  city: string | null;
  country: string | null;
  /** ISO 3166-1 alpha-2, e.g. `DE`. */
  countryCode: string | null;
}

/** The browser and device of a {@link SetupContext}, from the User-Agent. */
export interface SetupDevice {
  /** e.g. `Chrome`, `Safari`. */
  browser: string | null;
  /** e.g. `macOS`, `iOS`. */
  os: string | null;
  /** e.g. `iPhone`; null when the User-Agent does not say. */
  model: string | null;
}

export interface ResetSecretOptions {
  externalUsername: string;
  /** The IP address of the browser asking for the new QR, sent as `generateSecret` sends it: only when given (not empty). */
  clientIp?: string;
  /** The User-Agent of that browser, sent as `generateSecret` sends it: only when given (not empty). */
  userAgent?: string;
}

export interface ResetSecretResponse {
  /** New setup secret — show to user once */
  secret: string;
  externalUsername: string;
  expiresAt?: string;
  /** See GenerateSecretResponse.qrCodeDataUrl. */
  qrCodeDataUrl?: string;
  recoveryCodes?: string[];
}

/**
 * What the Touchque app last reported about the phone it runs on, for device trust.
 * Self-reported by the app; `signed` says the phone's hardware approval key signed the latest report.
 *
 * `state`: `compromised` (jailbroken/rooted or tampered), `unknown` (no report, or one older than
 * 14 days), `at_risk` (no screen lock, approval keys destroyed, no hardware key, debugger or developer
 * mode), otherwise `healthy`. `issues` lists the reasons behind the state.
 */
export interface DevicePosture {
  platform: 'ios' | 'android' | null;
  /** Hardware model, e.g. `iPhone15,3` or `Pixel 8`. */
  model?: string | null;
  /** e.g. `18.1` or `15`. */
  osVersion: string | null;
  /** Android security patch level (`YYYY-MM-DD`); null on iOS. */
  securityPatch?: string | null;
  appVersion: string | null;
  /** A passcode, PIN, pattern or password is set. */
  screenLock: boolean | null;
  biometrics?: 'face' | 'touch' | 'fingerprint' | 'iris' | 'none' | null;
  /** Jailbroken or rooted, by the app's checks. */
  jailbroken: boolean;
  /** Jailbroken/rooted or tampered; sticky until the phone reports clean for a cool-down. */
  compromised: boolean;
  /** Approvals are signed by a Secure Enclave / Keystore key that still works. */
  hardwareKey: boolean;
  /** How the hardware key was proven genuine; null when it was not attested. */
  attestation: 'apple-appattest' | 'android-key' | null;
  /** The latest report was signed by the phone's hardware key. */
  signed: boolean;
  /** ISO date-time of the latest report. */
  reportedAt: string | null;
  lastSeenAt: string | null;
  linkedAt?: string | null;
  state: 'healthy' | 'at_risk' | 'compromised' | 'unknown';
  issues: DevicePostureIssue[];
}

export type DevicePostureIssue =
  | 'jailbroken'
  | 'tampered'
  | 'integrity_failed'
  | 'no_report'
  | 'stale_report'
  | 'no_screen_lock'
  | 'keys_lost'
  | 'no_hardware_key'
  | 'debugger'
  | 'developer_mode';

export interface GetUserResponse {
  externalUsername: string;
  /** Set once the mobile app has linked (scanned) the secret. */
  deviceId: string | null;
  /** true once the secret has been linked to a device via /auth/secret/link. */
  used: boolean;
  frozen: boolean;
  createdAt: string;
  expireAt: string | null;
  /** The linked phone's posture, or null before a phone is linked. See {@link DevicePosture}. */
  device: DevicePosture | null;
}

// ─── Offline Sign ────────────────────────────────────────────────

/**
 * What the end user's page and your system know about a sign-in, for the risk engine and your
 * workspace's rules: the same inputs `login.request` takes, also accepted by the offline QR and
 * code, passkey sign-in and recovery. Every field is optional; leaving one out changes nothing.
 */
export interface RiskEvidenceOptions {
  /**
   * The page's Device risk identification, as it came: the `touchque_request_id` form field the
   * tag fills, the `X-Touchque-Device` header, or `deviceRisk.identify()`'s requestId. Sent
   * whenever it is a string, cut to 64 characters. `''` says the page should have carried one and
   * did not (`device_identification_missing`, measured only); leave it out where the page has no tag.
   */
  deviceRiskRequestId?: string;
  /** The page's device report (`deviceRisk.collect()`), passed through untouched. */
  deviceRisk?: string;
  /** The end user's page check from `@touchque/web` (`startClientSignals().encode()`), passed through untouched. */
  clientSignals?: string;
  /** When the user's sign-in security last changed in YOUR system (see `LoginRequestOptions.securityChanges`). */
  securityChanges?: SecurityChanges;
  /** For your Touchque Actions only (`event.context`): any JSON object up to 4 KB. Never shown on the phone. */
  context?: Record<string, unknown>;
}

/**
 * How risky Touchque's risk engine found a request, in one word instead of a score:
 * - `low`: allowed without number matching;
 * - `medium`: number matching for a signal that is not a blind spot;
 * - `high`: a hard signal;
 * - `critical`: the engine refused it (BLOCK);
 * - `unknown`: the only friction is a blind spot (no usable address, counters unavailable);
 * - `unavailable`: the risk engine gave no verdict.
 * New values may be added in minor versions. `riskScore`, where an answer still has it, is a
 * capped sum of flag weights, not a probability: compare `riskLevel` instead.
 */
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical' | 'unknown' | 'unavailable';

export interface OfflineChallengeOptions extends RiskEvidenceOptions {
  /** User identifier in YOUR system */
  externalUsername: string;
  /** The action being approved (an Action Type slug/id from your Dashboard) */
  type: string;
  /**
   * What the user is approving, shown on the phone (see LoginRequestOptions.details).
   * REQUIRED for critical action types.
   */
  details?: LoginRequestDetails;
  /** End user's IP / User-Agent: shown to the user as "where the request came from". */
  clientIp?: string;
  userAgent?: string;
  /** Seconds the challenge stays valid (30–300, default 120). */
  ttlSeconds?: number;
  /** Set false to skip the ready-made QR image (`qrDataUrl` is then null). */
  includeQrImage?: boolean;
  /**
   * The push request (`requestId` from `login.request` / `tq.start`) this QR is a fallback for.
   * Touchque then treats them as ONE sign-in: once the phone REJECTS the push the QR is dead
   * (no new QR is issued, a code for the old one is refused), and if the push asked for number
   * matching the QR asks for the same number. Always pass it when the QR follows a push.
   */
  requestId?: string;
  /** Ask for number matching on a standalone QR (implied when `requestId` points at a push that has one). */
  requireNumberMatch?: boolean;
  /**
   * `'compact'`: a smaller QR (`qr` starts with `TQ3:`, base45) for terminals and small screens. Same
   * challenge and same 7-character code; it carries no location block, so put what the phone should
   * show in `details`. Default `'standard'` (`TQ2.`).
   */
  qrFormat?: OfflineQrFormat;
  /** Also return `qrTerminal`: the QR drawn with Unicode half blocks, ready to print in a terminal. */
  includeQrTerminal?: boolean;
  /**
   * Your page can run a passkey ceremony for this sign-in. When the risk check asks for a
   * phishing-resistant approval and the user has a passkey, Touchque then refuses the QR with 403
   * `passkey_required` (`reason` `'risk'`) so the page runs the passkey instead; without it the
   * QR keeps a number to match. Default false, sent only when true.
   */
  passkeyCapable?: boolean;
}

/** The offline QR's format: `'standard'` (`TQ2.`) or `'compact'` (`TQ3:`, for terminals and small screens). */
export type OfflineQrFormat = 'standard' | 'compact';

export interface OfflineChallengeResponse {
  challengeId: string;
  /** QR text (`TQ2.…`, or `TQ3:…` for the compact format; encrypted for the user's phone, nothing in it is readable) — draw it as a QR code if you don't use `qrDataUrl`. */
  qr: string;
  /** The format of `qr`. */
  qrFormat?: OfflineQrFormat;
  /** `data:image/png;base64,…` ready for `<img src>`; null when `includeQrImage: false`. */
  qrDataUrl: string | null;
  /**
   * Only with `includeQrTerminal: true`: the QR drawn with Unicode half blocks (lines separated by
   * `\n`), ready to print in a terminal; null when it could not be drawn.
   */
  qrTerminal?: string | null;
  expiresAt: string;
  expiresInSeconds: number;
  /** True when the workspace allows the time-based code fallback (no camera). */
  totpAvailable: boolean;
  /**
   * Number matching: print this number under the QR. The phone shows three numbers (this one and
   * two decoys) after scanning and the user taps the one that matches the page. Absent when the
   * QR needs no number matching.
   */
  challengeCode?: string;
  /** "Why?" case code of this decision (`K7P-2QX`), as on `login.request`. */
  caseCode?: string;
  /** Why number matching is needed (a fixed list, never a score); absent when it is not. */
  reasons?: RiskReason[];
  /** How risky the risk engine found it (see {@link RiskLevel}). */
  riskLevel?: RiskLevel;
}

export interface OfflineVerifyOptions {
  challengeId: string;
  /** The 7 characters shown on the phone; dashes/spaces/case are ignored. */
  code: string;
}

export interface OfflineTotpVerifyOptions extends RiskEvidenceOptions {
  externalUsername: string;
  code: string;
  /** The action the code is for; critical actions are refused. */
  type?: string;
  clientIp?: string;
  /** The end user's browser (User-Agent), for the risk engine. */
  userAgent?: string;
  /** The push request this sign-in belongs to: a code is refused once the phone rejected it. */
  requestId?: string;
  /**
   * Your page can run a passkey ceremony for this sign-in. When the risk check asks for a
   * phishing-resistant approval and the user has a passkey, Touchque then refuses the code with 403
   * `passkey_required` (`reason` `'risk'`) so the page runs the passkey instead; without it the
   * code is checked as usual. Default false, sent only when true.
   */
  passkeyCapable?: boolean;
}

/**
 * What outage codes are for: one organization, or your own outage server(s).
 * Each scope has its own codes, so digests fetched for one scope are worthless
 * for any other, and `verifyTotp()` never accepts an outage code.
 */
export interface OfflineOutageScope {
  /** 1-64 characters of a-z, 0-9, ".", "_", "-" (compared in lower case). Keep it stable. */
  id: string;
  /**
   * 1-80 characters, shown on the user's phone under the normal time-based
   * code: "<name>: code for when Touchque can't be reached".
   */
  name: string;
}

export interface OfflineTotpVerifiersOptions {
  /** Up to 1,000 users; users x steps at most 24,000 a call. */
  externalUsernames: string[];
  /**
   * Required: the organization or server these codes are for. The user's
   * phone shows this scope's code once a call has named it for them.
   */
  scope: OfflineOutageScope;
  /** First 30-second step (default: the current one). */
  fromStep?: number;
  /** How many steps, 1-480 (default 480: 4 hours). */
  steps?: number;
}

export interface OfflineTotpVerifierUser {
  externalUsername: string;
  /** This user's first step. */
  fromStep: number;
  /** Base64, 16 bytes. */
  salt: string;
  /** Base64: kdf.length bytes per digest, digestsPerStep digests per step from fromStep. */
  digests: string;
}

export interface OfflineTotpVerifiersResult {
  stepSeconds: number;
  fromStep: number;
  steps: number;
  notAfterStep: number;
  /** The scope as Touchque stored it (id in lower case, name cleaned). */
  scope?: OfflineOutageScope;
  /** Digests per step: 1, the scope's outage code (answers without it had 2). */
  digestsPerStep?: number;
  kdf: { name: 'pbkdf2-sha256'; iterations: number; length: number };
  /** Only users who can use time-based codes now and whose phone shows this scope. */
  users: OfflineTotpVerifierUser[];
}

export interface OfflineVerifyResult {
  approved: boolean;
  /**
   * When not approved: invalid_code | locked | expired | used | unknown_challenge | request_rejected |
   * too_many_failures | frozen | step_up_required | passkey_required | phone_not_attested | blocked | …
   */
  reason?: string;
  /**
   * What lies behind `reason`, when the API names it: `'action'` (one of your Touchque Actions) or
   * `'risk'` (the risk check) for `passkey_required`, `'action'` for `blocked`.
   */
  detail?: string;
  /** Wrong codes left before the challenge locks (only with reason `invalid_code`). */
  attemptsLeft?: number;
  challengeId?: string;
  externalUsername?: string;
  type?: string;
  /** "Why?" case code of this decision (`K7P-2QX`), to show the user. */
  caseCode?: string;
  /** Why the risk check asked for more (a fixed list, never a score); absent when it did not. */
  reasons?: RiskReason[];
  /** How risky the risk engine found it (see {@link RiskLevel}). */
  riskLevel?: RiskLevel;
}

/** The device an offline sign-in pack is for (a laptop, a kiosk, a field tablet). */
export interface OfflineDeviceScope {
  /**
   * 1-64 characters of a-z, 0-9, ".", "_", "-", starting with a letter or a digit (compared in lower
   * case). One id per device for as long as it is installed; a reinstalled device gets a new one.
   */
  id: string;
  /** 1-80 characters: the device's name, shown on the person's phone. */
  name: string;
}

export interface OfflineDevicePackOptions {
  externalUsername: string;
  scope: OfflineDeviceScope;
  /** The account the person signs in to on that device (`ACME\jane`), 1-255 characters, shown on the phone. */
  account: string;
  /** How many new slots (offline sign-ins), 1-20 (default 10). */
  count?: number;
  /** How long the slots are valid for, from now: 1-30 days (default 14). */
  validDays?: number;
}

/** How the slot digests were made: PBKDF2-SHA256 with this many iterations and bytes. */
export interface OfflineDeviceKdf {
  name: 'pbkdf2-sha256';
  iterations: number;
  length: number;
}

/** One offline sign-in: the slow digest of its 10-character code and the QR only the person's phone opens. */
export interface OfflineDeviceSlot {
  /** The slot number; Touchque never issues an index twice. */
  index: number;
  /** Base64. */
  salt: string;
  /** Base64: PBKDF2-SHA256(code, salt || ":" || index, kdf.iterations, kdf.length). */
  digest: string;
  /** The slot QR (`TQ4:`): show it on the device's screen; only the person's phone can open it. */
  qr: string;
  /** The same QR drawn with Unicode half blocks (lines separated by `\n`), for a terminal; null when it could not be drawn. */
  qrTerminal?: string | null;
}

/** A device's next offline sign-ins for one person. Nothing in it can produce a code. */
export interface OfflineDevicePack {
  /** The scope as Touchque stored it (id in lower case, name cleaned) and its epoch (random per person and device). */
  scope: OfflineDeviceScope & { epoch: string };
  account: string;
  /** ISO 8601: the slots are not valid after this time. */
  validUntil: string;
  /** Characters of a slot's code (10). */
  codeLength: number;
  kdf: OfflineDeviceKdf;
  slots: OfflineDeviceSlot[];
}

export interface OfflineDeviceRevokeOptions {
  /** The device's scope id. */
  scopeId: string;
  /** Only this person's packs on the device; leave it out to revoke every person's. */
  externalUsername?: string;
  /** Why, up to 64 characters (`lost`, `stolen`, `reinstalled`; default `revoked`). */
  reason?: string;
}

export interface OfflineDeviceRevokeResult {
  /** How many packs (one per person on the device) were revoked. */
  revoked: number;
}

/** A slot the device accepted while it had no network. */
export interface OfflineDeviceUse {
  index: number;
  /** When the person signed in (a Date, or an ISO 8601 string): within the last 60 days. */
  at: Date | string;
}

export interface OfflineDeviceReportOptions {
  scopeId: string;
  externalUsername: string;
  /** 1-100 slots. */
  used: OfflineDeviceUse[];
}

export interface OfflineDeviceReportResult {
  /** Slots recorded (one OFFLINE_DEVICE_SIGN_IN log row each). */
  recorded: number;
  /** Slots left out: an index never issued or repeated, or a time more than 60 days ago or in the future. */
  ignored: number;
}

// ─── Login Resource ──────────────────────────────────────────────

export type LoginType = 'LOGIN' | 'DISABLE_2FA' | string;

/** Label → value pairs, or an explicit ordered list of `{ label, value }`. */
export type LoginRequestDetails =
  | Record<string, string | number>
  | Array<{ label: string; value: string | number }>;

export interface LoginRequestOptions {
  /** User identifier in YOUR system */
  externalUsername: string;
  /**
   * The type of action requiring 2FA confirmation.
   * Built-in types: 'LOGIN', 'DISABLE_2FA'
   * Custom types can be created/configured in your Touchque Dashboard.
   */
  type: LoginType;
  /** Optional reference (e.g. your internal transaction ID) */
  referenceId?: string;
  
  /** The IP address of the user initiating the request. Touchque will resolve this to a City/Country. */
  clientIp?: string;
  /**
   * The User-Agent string of the user's browser/device. Shown on the approval
   * screen as the requesting browser and device (e.g. "Chrome · macOS").
   */
  userAgent?: string;
  /**
   * Transaction context shown on the approval screen, so the user sees what
   * they are approving — e.g. `{ Amount: '1,250.00 USD', Recipient: 'Jane Doe' }`.
   * Keys and values are displayed as-is, in the order given.
   *
   * Limits (the request is rejected with a 400 otherwise — never truncated):
   * at most 8 entries, labels up to 40 characters, values up to 120
   * characters, strings or numbers only, no control characters.
   *
   * Always set this from your server-side state, never from browser input.
   */
  details?: LoginRequestDetails;
  /** Require the user to authenticate with FaceID / TouchID on their device to approve this request. */
  requireBiometric?: boolean;
  /**
   * Force Number Matching (anti-push-bombing).
   * When true, the user must type a matching code shown on their screen to approve.
   * The backend also auto-enables this if MFA fatigue is detected (2+ failed requests in 10 min).
   */
  requireNumberMatch?: boolean;
  /**
   * Digits of the matching number when one is shown: `3` for 100–999.
   * The longer of this and your workspace policy wins: a request can
   * lengthen the number, never shorten it.
   */
  challengeDigits?: 2 | 3;
  /**
   * How long the push waits for the person, in seconds: 30 (default) to 300.
   * Longer suits a request the person has to read first, such as an AI agent
   * asking on their behalf.
   */
  expiresIn?: number;
  /**
   * A browser pairing by QR code (`tq.qrPairings`): the pairing id, scanned and
   * confirmed on the phone. Only the phone that scanned it is asked, once, with
   * number matching, for the user it scanned for. Not with `reply`.
   */
  qrPairing?: string;
  /**
   * Ask the person to type something back on the phone: today `kind: 'code'`, a sign-in code
   * another service sent them. `key` is a one-time P-256 public key (`newCodeReplyKey()`); the
   * phone encrypts what was typed to it and `login.status().reply.ct` hands back only the
   * ciphertext: open it with `openCodeReply`. Such a request lives 5 minutes. Not with `qrPairing`.
   */
  reply?: LoginReplyRequest;
  /**
   * Silent sign-ins: the browser's device-bound key proof, exactly as the
   * browser sent it (`X-Touchque-Browser` header, made by `@touchque/web`).
   * When the user approves this request on the phone (or with a passkey),
   * Touchque remembers the browser, so a later `risk.check` can let the same
   * browser in without asking. Pass it through untouched; an invalid proof
   * only means "a browser Touchque does not know".
   */
  browserProof?: string;
  /**
   * The end user's page check from \`@touchque/web\` (\`startClientSignals().encode()\`),
   * passed through untouched: a browser driven by software (automation, an
   * AI browser agent) is never silent and asks with number matching, or is
   * refused where the workspace blocks it (403 \`automated_client\`).
   */
  clientSignals?: string;
  /**
   * The Touchque Device Risk report (from the Device Risk SDK's tag or
   * collect call), passed through untouched; optional. Used only when your
   * workspace turned Device risk on: its signals only ever ask for more
   * (never silent, number matching or a passkey), and a device your admin
   * marked "step up always" asks at once.
   */
  deviceRisk?: string;
  /**
   * The Touchque Device Risk identification (from the Device Risk SDK's tag:
   * its \`touchque_request_id\` form field or \`X-Touchque-Device\` header, or its
   * identify call); optional. Preferred over \`deviceRisk\`. Usable for this
   * account only. Sent whenever it is a string, cut to 64 characters: \`''\`
   * says the page should have carried one and did not
   * (\`device_identification_missing\`, measured only). Leave it out on pages
   * without the tag.
   */
  deviceRiskRequestId?: string;
  /**
   * The sign-in this request belongs to: the `correlationId` of the
   * `risk.check` (or the passkey sign-in step-up) that came before it for the
   * same user, within 10 minutes. Touchque's risk engine then reads them as
   * one sign-in. Any other value is ignored.
   */
  parentCorrelationId?: string;
  /**
   * Your page can run a passkey ceremony for this request (`@touchque/web`
   * `passkeys.approveLogin`). When Touchque's risk check asks for a
   * phishing-resistant approval and the user has a passkey, the request then
   * waits for the passkey (`requiresPasskey`) instead of a push. Default false.
   */
  passkeyCapable?: boolean;
  /**
   * For your Touchque Actions only (`event.context`): roles, plan, amount…
   * Any JSON object up to 4 KB. Never shown on the phone.
   */
  context?: Record<string, unknown>;
  /**
   * When the user's sign-in security last changed in YOUR system (a password
   * reset, a new email…). Touchque adds what it saw itself (the phone linked,
   * moved or recovered, passkeys added or removed) and gives access rules and
   * Actions the minutes since each: `minutesSince.mfaChange`, `.deviceChange`,
   * `.passwordChange`, `.emailChange`, `.phoneChange`, `.anyChange`.
   * Example rule: refuse `PAYOUT_CHANGE` within 24 hours of a 2FA change.
   */
  securityChanges?: SecurityChanges;
  /**
   * Where the action sends money or value. The phone shows it in full, first
   * and in groups of four, with a warning above it when it looks like one the
   * user used before but is not the same. Do not repeat it in `details`.
   */
  destination?: Destination;
  /** Language of the rows Touchque adds (the destination and its warning). Default `'tr'`. */
  locale?: 'tr' | 'en';
}

export type SecurityChangeKind = 'password' | 'mfa' | 'device' | 'email' | 'phone';

/** When each kind last changed: an ISO 8601 time, epoch milliseconds or a Date. */
export type SecurityChanges = Partial<Record<SecurityChangeKind, string | number | Date>>;

export type DestinationKind = 'iban' | 'account' | 'wallet' | 'address' | 'payee';

export interface Destination {
  kind: DestinationKind;
  /** The IBAN, account number, wallet address, delivery address or payee name. An IBAN must pass its check digits. */
  value: string;
  /** Destinations of this kind the user already uses in your system (saved payees, addresses); at most 50. */
  known?: string[];
}

export interface DestinationLookalike {
  field: string;
  reason: 'same_start_and_end' | 'confusable' | 'near_miss' | 'mixed_script';
  /** The known destination it resembles, masked (`TR33…1326`). */
  similarTo?: string;
}

/** What Touchque made of the request's `destination` (also shown on the phone). */
export interface DestinationCheck {
  /** The user approved it before, or it is in `known`. */
  known: boolean;
  /** Earlier destinations it looks like without being the same; empty when none. */
  lookalike: DestinationLookalike[];
}

export interface LoginRequestResponse {
  requestId: string;
  /** Challenge code for number matching UI (if enabled for this integration) */
  challengeCode?: string;
  /**
   * "Why?" case code of this decision (`K7P-2QX`). Show it to the user ("Tell
   * your support team: K7P-2QX"); your team opens the whole decision (each
   * check, the rule that matched, what would have let it through) by this code
   * in the dashboard (Logs → Look up a case).
   */
  caseCode?: string;
  /** Why number matching or a passkey is needed (a fixed list, never a score); absent for a plain push. */
  reasons?: RiskReason[];
  /** How risky the risk engine found it (see {@link RiskLevel}); absent from older servers. */
  riskLevel?: RiskLevel;
  message: string;
  expiresAt: string;
  /**
   * Present only when this integration has behavioral biometrics enabled
   * (TenantPolicy.behavioralBiometricsEnabled). Pass this down to your
   * frontend along with `requestId` to initialize the behavioral widget in
   * `@touchque/web` (`tq.behavioral.attach(...)`), scoped to your 2FA
   * challenge UI. Single-purpose and short-lived — do not reuse across requests.
   */
  telemetryToken?: string;
  /**
   * The workspace policy requires a phishing-resistant factor for this action:
   * no push was sent. Approve it with a passkey in the browser
   * (`@touchque/web` `passkeys.approveLogin({ requestId })`).
   */
  requiresPasskey?: boolean;
  /**
   * Mirror Alarm: have the page that shows this sign-in load `url` (a hidden
   * image) and send a beacon to it (`@touchque/web` does both). A page that is
   * not on your site, i.e. a real-time phishing proxy, gets the approval
   * refused (webhook reason `phishing_origin`). Allow its host in your CSP
   * `img-src` and `connect-src`.
   */
  canary?: { url: string };
  /** Only with a `destination`: whether the user used it before and what it looks like. */
  destination?: DestinationCheck;
}

/** How an approved request was confirmed, and whether that is phishing-resistant. */
export interface ApprovalAssurance {
  /** true only for passkeys (WebAuthn): the signature is bound to your site's origin. */
  phishingResistant: boolean;
  /** 'passkey' | 'push' | 'recovery_code' | ... */
  method: string | null;
}

export type LoginStatus = 'PENDING' | 'CONFIRMED' | 'REJECTED' | 'EXPIRED';

/** What `login.consume` answers: the approved request, used up by this call. */
export interface ConsumeResponse {
  consumed: true;
  requestId: string;
  externalUsername: string;
  type: string;
  referenceId: string | null;
  details: Array<{ label: string; value: string }> | null;
  confirmedVia: string | null;
  assurance: ApprovalAssurance | null;
  /** Device-signed proof of what was approved, when the phone holds a hardware key. */
  approvalProof: import('./approvalProof').ApprovalProof | null;
  /** Vishing Shield fields, as on `login.status`. */
  provisional?: boolean;
  reconfirmedAt?: string | null;
  revoked?: boolean;
  revokeReason?: 'UNDO' | 'COACHED' | null;
}

export interface LoginStatusResponse {
  status: LoginStatus;
  /** How the request was confirmed ('DEVICE', 'WEBAUTHN', ...); null until confirmed */
  confirmedVia?: string | null;
  /**
   * Device-signed proof of what was approved (only when the approving phone
   * holds a Secure Enclave key). Check it with `verifyApprovalProof`.
   */
  approvalProof?: import('./approvalProof').ApprovalProof | null;
  /** Set once CONFIRMED: rely on `assurance.phishingResistant` for high-assurance sessions. */
  assurance?: ApprovalAssurance | null;
  /**
   * The request can only be approved with a passkey: a phishing-resistant
   * policy, or the Vishing Shield moved it to a passkey at the phone tap
   * because the user was on a call (it is still PENDING then).
   */
  requiresPasskey?: boolean;
  /**
   * When the request expires (ISO 8601), as it is now: a request moved to a
   * passkey during a call gets 180 s more for the ceremony.
   */
  expiresAt?: string;
  /**
   * Vishing Shield: approved on the phone during a call. Still CONFIRMED;
   * the user's critical actions are refused (`blocked` / `provisional`) until
   * the phone re-confirms it after the call (`reconfirmedAt`) or the user
   * takes it back (`revoked`).
   */
  provisional?: boolean;
  /** When the phone re-confirmed a provisional approval after the call. */
  reconfirmedAt?: string | null;
  /** The user took this approval back on the phone: end what was built on it. */
  revoked?: boolean;
  /** `COACHED`: someone on the phone told the user to approve. `UNDO`: the user undid it. */
  revokeReason?: 'UNDO' | 'COACHED' | null;
  /** How risky the risk engine found the request (see {@link RiskLevel}); absent from older servers. */
  riskLevel?: RiskLevel;
  /**
   * A request made with `reply`, once the person typed it back: the ciphertext only. Open it
   * with `openCodeReply(privateKey, requestId, reply.ct)`. A CONFIRMED request without it was
   * approved without typing (an older app).
   */
  reply?: { ct: string; at?: string | null };
}

export interface WaitForApprovalOptions {
  requestId: string;
  /** How long to poll in total, ms (default: 30000 = 30s) */
  timeout?: number;
  /** Polling interval, ms (default: 1500) */
  pollInterval?: number;
}

/**
 * What `login.verify()` hands `onChallenge` as soon as the request exists,
 * before it waits: show `challengeCode` to the user now; the phone asks for it.
 */
export interface VerifyChallenge {
  requestId: string;
  /** The number to show when number matching is on (absent otherwise). */
  challengeCode?: string;
  expiresAt: string;
  /** Why number matching is needed (absent for a plain push). */
  reasons?: RiskReason[];
  /** The "Why?" case code of this decision. */
  caseCode?: string;
}

/** Options of `login.verify()` on top of the request's own. */
export interface VerifyOptions extends LoginRequestOptions {
  /** How long to wait for the user, in ms (default 30 000). */
  timeout?: number;
  pollInterval?: number;
  /**
   * Called once, right after the request is created and before any waiting,
   * with the number to show (number matching: the phone asks the user for
   * it). Not called when only a passkey can approve (verify() then throws
   * TouchquePasskeyRequiredError at once). An error it throws, or a promise
   * it returns that rejects, is logged and ignored: verify() keeps waiting.
   * Its return value is otherwise ignored.
   */
  onChallenge?: (challenge: VerifyChallenge) => unknown;
}

export interface WaitForApprovalResult {
  approved: boolean;
  status: LoginStatus;
}

// ─── Risk Resource (silent sign-ins) ─────────────────────────────

export interface RiskCheckOptions {
  /** User identifier in YOUR system */
  externalUsername: string;
  /** The action the user is about to do (default `'LOGIN'`). A critical action always asks. */
  type?: LoginType;
  /** End user's IP address: compared with the networks of the user's earlier approved sign-ins. */
  clientIp?: string;
  userAgent?: string;
  /** The browser's device-bound key proof (`X-Touchque-Browser`), passed through untouched. */
  browserProof?: string;
  /** The end user's page check from `@touchque/web` (`startClientSignals().encode()`): software driving the browser is never silent. */
  clientSignals?: string;
  /** The Touchque Device Risk report (from the Device Risk SDK's tag or collect call), passed through untouched; optional. A device signal is never silent. */
  deviceRisk?: string;
  /**
   * The Touchque Device Risk identification (from the Device Risk SDK's tag: its `touchque_request_id`
   * field or `X-Touchque-Device` header, or its identify call); optional. Preferred over `deviceRisk`.
   * Sent whenever it is a string, cut to 64 characters; `''` says the page should have carried one and did not.
   */
  deviceRiskRequestId?: string;
  /**
   * Your own limit on how long ago the last phone approval in this browser
   * may be, in seconds (integer, 0 = always ask). Touchque never goes beyond
   * its own limit (7 days).
   */
  maxAgeSeconds?: number;
  /** For your Touchque Actions only (`event.context`). Any JSON object up to 4 KB. */
  context?: Record<string, unknown>;
}

/** One reason behind a `risk.check` answer. Show `text` or translate `code`. */
export interface RiskReason {
  /**
   * Why it was silent: `known_browser`, `recent_approval`, `same_phone`,
   * `familiar_network`, `no_risk_signal`. Why it asks: `no_browser_key`,
   * `new_browser`, `approval_too_old`, `policy_every_sign_in`, `other_phone`,
   * `new_country`, `new_network`, `network_unknown`, `hosting_network`,
   * `critical_action`, `sensitive_action`, `risk_signal`, `push_fatigue`,
   * `fraud_report`, `new_factor`, `vishing_shield`, `checks_incomplete`,
   * `silent_mode_shadow`, `phone_not_linked`, `frozen`, `automated_client`,
   * … New codes are added in minor versions. `action`: one of your Touchque
   * Actions asked (`text` is its reason, `action` its slug).
   */
  code: string;
  /** English text. */
  text: string;
  /** With `code: 'action'`: the slug of the Action. */
  action?: string;
}

export interface RiskCheckResult {
  /**
   * `false` only when Touchque answered exactly `prompt: false`: nothing
   * about this sign-in is new, let the user in without a push. Anything else
   * (including an unreadable answer) is `true`: ask on the phone as usual.
   */
  prompt: boolean;
  reasons: RiskReason[];
  /**
   * "Why?" case code of this decision (`K7P-2QX`). Show it to the user ("Tell
   * your support team: K7P-2QX"); your team opens the whole decision (each
   * check, the rule that matched, what would have let it through) by this code
   * in the dashboard (Logs → Look up a case).
   */
  caseCode?: string;
  /** How sure Touchque is that this is the user (default `'normal'`). */
  assurance: 'high' | 'normal' | 'low';
  /**
   * `'shadow'`: silent sign-ins are only measured for this workspace, so
   * `prompt` is always true and the reasons say what would have happened.
   */
  silentMode: 'enforce' | 'shadow';
  /**
   * This check's id. When it asks (`prompt: true`), pass it as
   * `parentCorrelationId` on the `login.request` that follows for the same
   * user (within 10 minutes): Touchque then reads both as one sign-in.
   * Absent from older servers.
   */
  correlationId?: string;
}

export interface RiskBrowsersOptions {
  externalUsername: string;
}

/** A browser Touchque knows for a user: one the user approved on the phone (or with a passkey). */
export interface RiskBrowser {
  /** RFC 7638 thumbprint of the browser's key: pass it to `forgetBrowsers` to forget this one. */
  thumbprint: string;
  label: string | null;
  createdAt: string;
  /** Last phone or passkey approval in this browser. */
  lastMfaAt: string | null;
  /** How that approval was given, e.g. `'push'` or `'passkey'`. */
  lastMfaMethod: string | null;
  lastSeenAt: string | null;
  /** Last sign-in Touchque let through without asking. */
  lastSilentAt: string | null;
}

export interface RiskBrowsersResponse {
  browsers: RiskBrowser[];
}

export interface ForgetBrowsersOptions {
  externalUsername: string;
  /** One browser; leave out to forget every browser of the user (e.g. after a password reset). */
  thumbprint?: string;
}

export interface ForgetBrowsersResponse {
  forgotten: number;
}

// ─── Recovery Resource (Never Locked Out) ────────────────────────

export type RecoveryStatus = 'AWAITING_DEVICE' | 'VOUCHING' | 'COOLING' | 'COMPLETED' | 'VETOED' | 'EXPIRED' | 'FAILED';

export interface RecoveryVoucherEligibility {
  externalUsername: string;
  /** Can vouch today: a linked phone with a hardware key, not frozen, not on probation. */
  eligible: boolean;
  /** Why not: `no_phone`, `no_hardware_key`, `keys_lost`, `frozen`, `on_probation`, `same_phone`. */
  reason?: string;
}

export interface RecoveryVouchersResponse {
  externalUsername: string;
  vouchers: RecoveryVoucherEligibility[];
  updatedAt: string | null;
  /** The user's own account is on probation after a vouch recovery until then. */
  probationUntil: string | null;
}

export interface SetRecoveryVouchersOptions {
  externalUsername: string;
  /** Other users of your workspace; at most 5 are kept. Ask for the user's phone before you change it. */
  vouchers: string[];
}

export interface StartRecoveryOptions extends RiskEvidenceOptions {
  externalUsername: string;
  /** The user's IP address (the risk engine and the vouchers see it). */
  clientIp?: string;
  userAgent?: string;
  /** How the vouchers know the user. */
  displayName?: string;
  /** Fill up a short named list, e.g. with the organization's admins. */
  fallbackVouchers?: string[];
  /** More vouchers than the floor of 2. */
  required?: number;
  /** A longer cooling-off than the floor of 15 minutes (default 60). */
  coolOffMinutes?: number;
  /** What the vouchers' phones show instead of the default English lines. */
  details?: Array<{ label: string; value: string }>;
  /** What the old phone shows (approve to move now, reject to stop) instead of the default English lines. */
  noticeDetails?: Array<{ label: string; value: string }>;
}

export interface RecoveryVoucherState {
  externalUsername: string;
  source?: 'nominated' | 'fallback';
  state: 'waiting' | 'pending' | 'approved' | 'expired' | 'unreachable';
  /** The number this voucher must type, while their request is open. */
  code: string | null;
}

export interface RecoveryReceipt {
  seq: number;
  at: string;
  step: string;
  actor: Record<string, unknown>;
  data: Record<string, unknown>;
  prev: string | null;
  hash: string;
}

export interface RecoveryCase {
  recoveryId: string;
  externalUsername: string;
  method: 'vouch' | 'old_phone' | 'transfer';
  status: RecoveryStatus;
  required: number;
  approvals: number;
  vouchers: RecoveryVoucherState[];
  oldPhone: { notified: boolean; code: string | null };
  coolOffMinutes: number;
  coolOffUntil: string | null;
  elevated: boolean;
  reasons: string[];
  location: string | null;
  newPhoneBound: boolean;
  expiresAt: string;
  completedAt: string | null;
  endedReason: string | null;
  endedBy: string | null;
  createdAt: string;
  receipts: RecoveryReceipt[];
}

export interface RecoveryStarted extends RecoveryCase {
  /** One-time; shown once. */
  bindCode: string;
  /** Show it as a QR: the Touchque app on the new phone scans it. */
  bindUri: string;
  /** "Why?" case code of the decision to start it (`K7P-2QX`); absent from older servers. */
  caseCode?: string;
  /** How risky the risk engine found the start (see {@link RiskLevel}); `reasons` says why the bar was raised. */
  riskLevel?: RiskLevel;
}

export interface VetoRecoveryOptions {
  /** Who stopped it, e.g. the admin's e-mail (shown in the receipts). */
  by?: string;
  /** Default `partner_veto`. */
  reason?: string;
}

export interface ListRecoveriesOptions {
  externalUsername?: string;
  /** Only running recoveries of the workspace. */
  open?: boolean;
}

// ─── Webhook Resource ────────────────────────────────────────────

export interface VerifyWebhookOptions {
  /** Raw request body as string, exactly as received (before JSON.parse). */
  rawBody: string;
  /**
   * The signature to check against. Pass the value of the `x-signature`
   * header. Optional: if omitted, the SDK falls back to the `signature`
   * field Touchque also embeds in the JSON body.
   */
  signature?: string;
  /**
   * Reject the webhook if its `timestamp` is more than this many seconds
   * from now (replay protection). Default 300 (5 minutes). Set to 0 to
   * disable the freshness check.
   */
  toleranceSeconds?: number;
  /**
   * De-duplicates deliveries by their signed `jti`. A second delivery with
   * the same `jti` throws `TouchqueWebhookReplayError`. Use
   * `MemoryWebhookReplayCache` for a single process, or implement this
   * interface over Redis / your database when you run several instances.
   */
  replayCache?: WebhookReplayCache;
}

/**
 * Storage for webhook `jti`s already accepted. `checkAndSet` must atomically
 * record `jti` for `ttlSeconds` and return `true` if it was NOT seen before.
 */
export interface WebhookReplayCache {
  checkAndSet(jti: string, ttlSeconds: number): boolean;
}

export interface WebhookPayload {
  event: string;
  requestId: string;
  externalUsername: string;
  /**
   * A login result: `SUCCESS` or `REJECTED`. An event webhook may carry its
   * own (a recovery's, for example).
   */
  status: 'SUCCESS' | 'REJECTED' | (string & {});
  timestamp: string;
  /**
   * On a SUCCESS webhook, the approving phone's device-signed proof of what
   * was approved (when it holds a Secure Enclave key). Check it with
   * `verifyApprovalProof` before releasing money or data.
   */
  approvalProof?: import('./approvalProof').ApprovalProof;
  /** On SUCCESS: how it was approved and whether that was phishing-resistant. */
  assurance?: ApprovalAssurance;
  /** On REJECTED: why (see `WebhookReasons`). Treat unknown values as a rejection. */
  reason?: string;
  /** On SUCCESS: approved during a call (Vishing Shield); an `APPROVAL_RECONFIRMED` or `APPROVAL_REVOKED` event follows. */
  provisional?: boolean;
  /**
   * A login result: the request's score, a capped sum of the risk flags' weights (not a
   * probability, and not comparable across flags). Read `riskLevel` instead.
   */
  riskScore?: number;
  /** A login result: how risky the risk engine found the request (see {@link RiskLevel}); absent from older servers. */
  riskLevel?: RiskLevel;
  [key: string]: unknown;
}

/**
 * `reason` values of a REJECTED login webhook. Treat a value you do not know
 * as a rejection: new ones are added in minor versions.
 */
export const WebhookReasons = {
  /** The user tapped Reject. */
  USER_REJECTED: 'user_rejected',
  /** The user said "this wasn't me": 2FA is frozen. */
  USER_REPORTED_FRAUD: 'user_reported_fraud',
  /** The user said someone on the phone told them to approve: 2FA is frozen; treat it as a takeover in progress. */
  USER_REPORTED_COACHED: 'user_reported_coached',
  /** An AI agent's request: the user said no and blocked the agent from asking them again (no 2FA freeze). */
  USER_BLOCKED_AGENT: 'user_blocked_agent',
  /** Approved, then refused by the risk engine on evidence seen at the tap. */
  RISK_REVERSED: 'risk_reversed',
  /** Refused for now; the user's next request asks for number matching. */
  RISK_STEP_UP: 'risk_step_up',
  /** The approval carried a device signature that did not verify. */
  APPROVAL_SIGNATURE_INVALID: 'approval_signature_invalid',
  /** The phone reports itself jailbroken or tampered and the action is critical. */
  DEVICE_INTEGRITY_FAILED: 'device_integrity_failed',
  /** Vishing Shield: approved during a call (or with the screen shared / remote-controlled), critical, and no passkey to fall back on. */
  VISHING_SUSPECTED: 'vishing_suspected',
  /** Mirror Alarm: the sign-in page was not on your site (a real-time phishing proxy). */
  PHISHING_ORIGIN: 'phishing_origin',
} as const;

/**
 * `event` values of Touchque's event webhooks (same `callbackUrl` as the
 * login results). Ignore types you do not know.
 */
export const WebhookEvents = {
  DEVICE_LINKED: 'DEVICE_LINKED',
  DEVICE_UNLINKED: 'DEVICE_UNLINKED',
  PASSKEY_REGISTERED: 'PASSKEY_REGISTERED',
  PASSKEY_DELETED: 'PASSKEY_DELETED',
  /** After the call, the user confirmed a provisional approval was theirs: critical actions are allowed again. */
  APPROVAL_RECONFIRMED: 'APPROVAL_RECONFIRMED',
  /** The user took an approval back (`reason`: `COACHED` or `UNDO`): end the session or stop the action built on it. */
  APPROVAL_REVOKED: 'APPROVAL_REVOKED',
  /** Mobile SDK: send this push to your app with your own APNs / FCM keys (`mobilePushFromWebhook`). */
  MOBILE_PUSH: 'MOBILE_PUSH',
  // Never Locked Out (tq.recovery): each carries `recoveryId` and `status`.
  /** A recovery started for a user whose phone is gone. */
  RECOVERY_STARTED: 'RECOVERY_STARTED',
  /** The new phone scanned the recovery QR. */
  RECOVERY_DEVICE_BOUND: 'RECOVERY_DEVICE_BOUND',
  /** Enough vouchers approved; the cooling-off runs until `coolOffUntil`. */
  RECOVERY_COOLING: 'RECOVERY_COOLING',
  /** The account moved to the new phone (`method`: `vouch` or `old_phone`; `probationUntil` after a vouch). */
  RECOVERY_COMPLETED: 'RECOVERY_COMPLETED',
  /** The old phone, a voucher or an admin stopped the recovery (`reason`, `by`). */
  RECOVERY_VETOED: 'RECOVERY_VETOED',
  /** The recovery ran out of time, or a new one replaced it (`reason`). */
  RECOVERY_EXPIRED: 'RECOVERY_EXPIRED',
  /** The recovery failed (`reason`: `not_enough_approvals`, `new_phone_key_changed`, `account_gone`). */
  RECOVERY_FAILED: 'RECOVERY_FAILED',
  // Help desk (tq.assist): each carries `assistId` (except ASSIST_CLAIM_UNVERIFIED), `agentRef` and `agentName`.
  /** An IT agent opened a help-desk session on a person's account. */
  ASSIST_OPENED: 'ASSIST_OPENED',
  /** The help-desk session ended (`reason`). */
  ASSIST_ENDED: 'ASSIST_ENDED',
  /** The person confirmed on their phone that they are on the call with IT (`requestId`, `action`, `caseCode`). */
  ASSIST_CHECK_PASSED: 'ASSIST_CHECK_PASSED',
  /** The check failed (`outcome`: `wrong_number`, `not_me`, `coached`, `declined`): page someone. */
  ASSIST_CHECK_FAILED: 'ASSIST_CHECK_FAILED',
  /** The help desk lifted the person's 2FA freeze after a passed check on their phone (`requestId`). */
  ASSIST_UNFROZEN: 'ASSIST_UNFROZEN',
  /** The person checked on their phone that the IT agent working on their account is real. */
  ASSIST_CLAIM_CONFIRMED: 'ASSIST_CLAIM_CONFIRMED',
  /** Someone said they were from IT and nobody from IT was working on the account (`caseCode`): page someone. */
  ASSIST_CLAIM_UNVERIFIED: 'ASSIST_CLAIM_UNVERIFIED',
  // AI agents (tq.agents): changes partners may act on, and what Touchque noticed.
  /** An AI agent was registered. */
  AGENT_CREATED: 'AGENT_CREATED',
  /** An AI agent was suspended (through the API or the dashboard): its tokens stopped working. */
  AGENT_SUSPENDED: 'AGENT_SUSPENDED',
  /** An AI agent may act again. */
  AGENT_RESUMED: 'AGENT_RESUMED',
  /** An AI agent was revoked for good. */
  AGENT_REVOKED: 'AGENT_REVOKED',
  /** A key was added to an AI agent. */
  AGENT_KEY_ADDED: 'AGENT_KEY_ADDED',
  /** A key was removed from an AI agent; tokens bound to it stopped working. */
  AGENT_KEY_REMOVED: 'AGENT_KEY_REMOVED',
  /** The kill switch stopped every AI agent of the workspace. */
  AGENTS_PAUSED: 'AGENTS_PAUSED',
  /** The kill switch was turned off. */
  AGENTS_RESUMED: 'AGENTS_RESUMED',
  /** An AI agent's policy changed. */
  AGENT_POLICY_CHANGED: 'AGENT_POLICY_CHANGED',
  /** The workspace's agent policy (every agent's floor) changed. */
  AGENT_WORKSPACE_POLICY_CHANGED: 'AGENT_WORKSPACE_POLICY_CHANGED',
  /** An approval token was used. */
  AGENT_APPROVAL_REDEEMED: 'AGENT_APPROVAL_REDEEMED',
  /** A person stopped an AI agent from asking them ("this wasn't me", coached, or three rejections). */
  AGENT_BLOCKED_BY_PERSON: 'AGENT_BLOCKED_BY_PERSON',
  /** An admin let an AI agent ask a person again. */
  AGENT_UNBLOCKED_FOR_PERSON: 'AGENT_UNBLOCKED_FOR_PERSON',
  /** An AI agent sent the same request to the same person three times in 10 minutes. */
  AGENT_LOOP_DETECTED: 'AGENT_LOOP_DETECTED',
  /** An AI agent asked a person for a mandate. */
  AGENT_MANDATE_REQUESTED: 'AGENT_MANDATE_REQUESTED',
  /** A mandate was ended. */
  AGENT_MANDATE_REVOKED: 'AGENT_MANDATE_REVOKED',
  /** An AI agent's text carried an instruction to the model or a link that carries data; the request was refused. */
  AGENT_INJECTION_SUSPECTED: 'AGENT_INJECTION_SUSPECTED',
  /** An approval came back sooner than a person can answer; it is never usable. */
  AGENT_INHUMAN_APPROVAL: 'AGENT_INHUMAN_APPROVAL',
  /** A new or renamed AI agent's name read like another agent's; it was refused. */
  AGENT_LOOKALIKE_NAME: 'AGENT_LOOKALIKE_NAME',
} as const;

// ─── Protect Wrapper ─────────────────────────────────────────────

export interface ProtectOptions<TArgs extends any[]> {
  /** The action type (e.g. 'WITHDRAW', 'LOGIN') */
  type: string;
  /** Function to extract the externalUsername from the wrapped function's arguments */
  getUserIdentifier: (...args: TArgs) => string;
  /** Optional function to extract a referenceId from the arguments */
  getReferenceId?: (...args: TArgs) => string | undefined;
  /**
   * Optional function returning the end user's request context (IP address,
   * User-Agent) and transaction details shown on the approval screen.
   */
  getContext?: (...args: TArgs) => Pick<LoginRequestOptions, 'clientIp' | 'userAgent' | 'details'> | undefined;
  /** Timeout in ms */
  timeout?: number;
  /** Polling interval in ms */
  pollInterval?: number;
  /** Show the number to the user as soon as the request exists (see `VerifyOptions.onChallenge`). */
  onChallenge?: VerifyOptions['onChallenge'];
}

// ─── Errors ──────────────────────────────────────────────────────

export interface TouchqueErrorData {
  error?: string;
  message?: string;
  code?: string;
  /**
   * Why: an offline code that was not approved (`invalid_code`, `locked`, `expired`, `used`, …), or
   * what lies behind `code`: `'action'` (one of your Touchque Actions) or `'risk'` for
   * `passkey_required`, `'action'`, `'risk'`, `'geo_policy'`, `'access_policy'`… for `blocked`.
   */
  reason?: string;
  /**
   * `POST /offline/totp/verify`: what refused the code (`'action'`, `'risk'` with `passkey_required`;
   * `'action'`, `'geo_policy'`, `'access_policy'`, `'automated_client'` with `blocked`).
   */
  blockedBy?: string;
  /** Offline sign: wrong codes left before the challenge locks. */
  attemptsLeft?: number;
  /** Seconds to wait before retrying (429 / 423, 503 `risk_unavailable`). */
  retryAfter?: number;
  /**
   * The code to show the user: a refusal's "Why?" case code (`K7P-2QX`), or on a 5xx the
   * error code (`7K2-P9Q-XMB`: 9 characters, XXX-XXX-XXX) that Touchque support looks up.
   */
  caseCode?: string;
  /** The `X-Request-Id` of the call: Touchque's answer header, else the body's, else the one sent. Log it. */
  requestId?: string;
  /** Where to send the user instead, e.g. `never_locked_out` on a help-desk check with no phone. */
  route?: string;
  /** The feature a `feature_not_in_plan` / `feature_read_only` / `feature_off` refusal is about (`device_risk`…). */
  feature?: string;
  /** Touchque Login Management API: the request field a refusal is about (`passkeyDomain`, `url`, `enabled`…). */
  field?: string;
  /** `passkeys_exist`: how many customer passkeys the change would leave behind. */
  count?: number;
}

// ─── Help desk (assist sessions) ─────────────────────────────────

export interface OpenAssistOptions {
  /** The person IT is helping. */
  externalUsername: string;
  /** The signed-in agent: `name` (and `title`) are shown on the person's phone; `ref` is your id for them (default `name`). */
  agent: { name: string; title?: string; ref?: string };
  /** A ticket or a few words, for the log. */
  reason?: string;
  /** 5–120. Default 30. */
  ttlMinutes?: number;
  /** Send the person's phone the calm notice. Default true. */
  notify?: boolean;
}

export type AssistCheckOutcome = 'pending' | 'verified' | 'wrong_number' | 'not_me' | 'coached' | 'declined' | 'expired';

export interface AssistCheck {
  requestId: string;
  action: string;
  actionText: string;
  outcome: AssistCheckOutcome;
  createdAt: string;
  spentAt: string | null;
  expiresAt: string | null;
}

export interface AssistSession {
  id: string;
  externalUsername: string;
  status: 'OPEN' | 'ENDED';
  agent: { ref: string; name: string; title: string | null };
  reason: string | null;
  notified: boolean;
  openedAt: string;
  expiresAt: string;
  endedAt: string | null;
  /** `ended`, `expired`, `replaced`, or yours. */
  endedReason: string | null;
  /** The person has a working Touchque phone to check on; false: Never Locked Out. */
  phone: boolean;
  frozen: boolean;
  checks: AssistCheck[];
}

export interface VerifyAssistOptions {
  /** `reset_2fa`, `reset_password`, `activation_link`, `recovery_link`, `unlock`, `new_phone`, `remove_passkey`, or your own (lowercase, digits, underscores). */
  action: string;
  /** Shown on the phone: "IT (<agent>) is about to <actionText>". */
  actionText?: string;
  /** Your own lines for the phone instead of the default. */
  details?: Array<{ label: string; value: string }>;
}

export interface AssistCheckStarted {
  requestId: string;
  /** Show it to the agent only: they read it to the person, who types it on the phone. */
  challengeCode: string;
  expiresAt: string;
  action: string;
}

// ── QR pairing (tq.qrPairings) ──

/** Where a browser pairing stands. */
export type QrPairingState = 'waiting' | 'scanned' | 'confirmed' | 'requested' | 'approved' | 'refused' | 'reported' | 'expired';

export interface CreateQrPairingOptions {
  /** RFC 7638 thumbprint of the browser's key, base64url (`@touchque/web` `browserKey.thumbprint()`). */
  keyThumbprint: string;
  /** The end user's IP: the phone is told where the browser is and whether it is on the same network. */
  clientIp?: string;
  /** The end user's User-Agent. */
  userAgent?: string;
  /** A short name the phone shows, e.g. "Chrome 155". */
  browser?: string;
  /** E.g. "macOS 15". */
  os?: string;
  /** How long the QR code can be scanned: 30 to 300 seconds (default 120). */
  ttlSeconds?: number;
}

export interface CreatedQrPairing {
  pairingId: string;
  expiresAt: string;
  /** The one-time nonce in the QR code (Touchque keeps only its SHA-256). */
  nonce: string;
  /** What the QR code says: `touchque://pair-browser?v=1&p=…&n=…&k=…`. */
  uri: string;
}

export interface QrPairingProximity {
  sameNetwork: boolean | null;
  sameCountry: boolean | null;
  /** `different_country`, `different_network`. */
  warnings: string[];
}

export interface QrPairing {
  pairingId: string;
  state: QrPairingState;
  keyThumbprint: string;
  expiresAt: string;
  /** The login request made with this pairing, once asked. */
  requestId?: string | null;
  /** Present once scanned: the user whose account is on the phone that scanned. */
  externalUsername?: string;
  scannedAt?: string;
  confirmedAt?: string | null;
  phone?: { country: string | null; location: string | null };
  browser?: { country: string | null; location: string | null };
  proximity?: QrPairingProximity;
  /** Why it was refused (by you, or declined on the phone). */
  outcome?: { reason: string; message: string; caseCode: string | null; deviceCode: string | null; at: string };
  /** The person said someone told them to scan it: their 2FA is frozen. */
  reportedAt?: string;
}

export interface RefuseQrPairingOptions {
  reason: 'policy' | 'device_not_approved' | 'too_many_browsers' | 'rate_limited' | 'no_account' | 'other';
  /** What the phone shows, up to 300 characters of plain text. */
  message: string;
  /** A "Why?" case code for your support team (`ABC-123`). */
  caseCode?: string;
  /** Your code for the computer (`ABC-123`), shown on the phone. */
  deviceCode?: string;
}

/** `login.request` `reply`: what the person types back on the phone, encrypted to `key`. */
export interface LoginReplyRequest {
  kind: 'code';
  /** Your one-time P-256 public key: `newCodeReplyKey().publicKey`. */
  key: string;
  /** Where the code went, shown on the phone. */
  channel?: 'sms' | 'whatsapp' | 'email' | 'app' | 'backup' | 'other';
  /** The masked number or address it went to (`+**********26`), shown on the phone; at most 40 characters. */
  target?: string;
}

// ─── Safe Guard (Safe transactions approved on the phone) ────────

/** How TouchqueSafeGuard treats a transaction: `governance` is scheduled and waits; `exit` is the emergency exit. */
export type SafeTxClass = 'tighten' | 'ordinary' | 'governance' | 'exit';

/** The guard's settings for this Safe, as you read them from chain. */
export interface SafeGuardConfig {
  threshold: number;
  govThreshold: number;
  /** Seconds. */
  govDelay: number;
  /** Seconds. */
  exitDelay: number;
  /** With the address lock on, a payment or allowance outside the address book is a governance change. */
  recipientLock?: boolean;
}

/** An entry of the guard's address book: the phone names the address with its label. */
export interface SafeGuardRecipient {
  address: string;
  /** At most 64 bytes, without control, bidi or invisible characters. */
  label?: string;
}

/** The raw Safe transaction and what the phone needs to decode it like the guard. */
export interface SafeGuardTx extends SafeTxTarget {
  config: SafeGuardConfig;
  /** MultiSendCallOnly contracts the guard opens call by call (at most 5). */
  batchTargets?: string[];
  recipients?: SafeGuardRecipient[];
  /** This approver's index in the guard: the approval names it. */
  approverIndex: number;
  /** The language of the rows on the phone, `'tr'` by default. */
  locale?: 'en' | 'tr';
}

export interface SafeGuardRequestOptions {
  /** User identifier in YOUR system (the approver). */
  externalUsername: string;
  /** An action type from your dashboard. */
  type: string;
  safeTx: SafeGuardTx;
  /** Your own id for this transaction. */
  referenceId?: string;
  /** Seconds, 30 to 300 (default 300: reading a transaction takes longer than a sign-in). */
  expiresIn?: number;
  clientIp?: string;
  userAgent?: string;
}

export interface SafeGuardRequestResponse extends LoginRequestResponse {
  /** Touchque's own decoding, for your logs and screens. The phone decodes for itself. */
  safeTx: {
    class: SafeTxClass;
    flags: string[];
    safeTxHash: string;
    governanceHash: string | null;
    rows: SafeDisplayRow[];
  };
}

export interface SafeGuardStatusResponse {
  requestId: string;
  externalUsername: string;
  status: LoginStatus;
  /** Given during a call or after a risky Second Thought answer: the person confirms it again later. */
  provisional: boolean;
  safeTx: {
    class: SafeTxClass;
    flags: string[];
    safeTxHash: string;
    governanceHash: string | null;
    /** `approve`: append to the owners' signatures. `schedule`: send `guard.schedule`. */
    purpose: 'approve' | 'schedule';
    approverIndex: number;
    /** Once approved: the 105-byte approval, 0x hex. Check it with `verifySafeApproval`. */
    approval?: string;
    /** Once approved: Unix seconds. */
    expiresAt?: number;
  } | null;
}
