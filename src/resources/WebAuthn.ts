// WebAuthn/FIDO2 (passkey) — a phishing-resistant approval path alongside the
// push+device flow (tq.login.verify). Server-to-server, like every other
// resource here: the passkey ceremony runs in the browser
// (navigator.credentials.create()/get(), or the @touchque/web SDK), your
// backend collects that JSON and relays it through these methods.

import { HttpClient } from '../core/HttpClient';
import type { RiskEvidenceOptions, RiskLevel, RiskReason } from '../types';
import { riskEvidenceBody } from './riskEvidence';

export interface WebAuthnRegisterOptionsRequest {
  externalUsername: string;
  /**
   * Register a *resident* (discoverable) credential with forced user
   * verification and a stable WebAuthn user handle — the shape a
   * passwordless-primary login (see `primaryOptions`) authenticates against.
   * Omit for the classic second-factor credential.
   */
  discoverable?: boolean;
  /**
   * Required when the user has a linked phone (API 403
   * `enrollment_approval_required`): the requestId of a `PASSKEY_ENROLL`
   * approval the user gave on the phone, at most 10 minutes old, used once.
   * touchqueRouter's /passkey/register/options runs that approval for you.
   */
  approvalRequestId?: string;
}

/** Passed straight through to navigator.credentials.create() in the browser. */
export type WebAuthnRegistrationOptions = Record<string, unknown>;

export interface WebAuthnRegisterVerifyRequest {
  externalUsername: string;
  /** The RegistrationResponseJSON returned by navigator.credentials.create(). */
  response: Record<string, unknown>;
  /** Optional display label for this credential (e.g. "MacBook Touch ID"). */
  label?: string;
}

export interface WebAuthnRegisterVerifyResponse {
  verified: boolean;
  credentialId: string;
}

export interface WebAuthnAuthenticateOptionsRequest {
  /** The pending LoginRequest id this WebAuthn assertion will approve. */
  requestId: string;
}

/** Passed straight through to navigator.credentials.get() in the browser. */
export type WebAuthnAuthenticationOptions = Record<string, unknown>;

export interface WebAuthnAuthenticateVerifyRequest {
  requestId: string;
  /** The AuthenticationResponseJSON returned by navigator.credentials.get(). */
  response: Record<string, unknown>;
}

export interface WebAuthnAuthenticateVerifyResponse {
  success: boolean;
  message: string;
  /** The user whose login request was approved (set by Touchque, not by the browser). */
  externalUsername?: string;
  requestId?: string;
}

export interface WebAuthnPrimaryOptionsRequest {
  /**
   * The account to authenticate (username-first passwordless-primary login).
   * Leave it out for options that accept any passkey of your site (empty
   * `allowCredentials`): passkey autofill (WebAuthn conditional mediation),
   * where nobody has typed an email yet. The assertion then names the user.
   */
  externalUsername?: string;
}

/** `primaryAvailability()`: whether passkey sign-in is on for your workspace. */
export interface WebAuthnPrimaryAvailability {
  /** On: show the passkey button and passkey autofill. Off: show neither. */
  enabled: boolean;
  /** What the options will ask of the authenticator; null when off. */
  userVerification: 'required' | 'preferred' | null;
}

export interface WebAuthnPrimaryOptionsResponse {
  /** Opaque id tying the browser assertion back to this attempt. */
  attemptId: string;
  /** Passed straight through to navigator.credentials.get() in the browser. */
  options: Record<string, unknown>;
}

export interface WebAuthnPrimaryVerifyRequest extends RiskEvidenceOptions {
  attemptId: string;
  /** The AuthenticationResponseJSON returned by navigator.credentials.get(). */
  response: Record<string, unknown>;
  /** The end user's IP address: the risk engine and your country and access rules read it. */
  clientIp?: string;
  /** The end user's browser (User-Agent), for the risk engine. */
  userAgent?: string;
}

export interface WebAuthnPrimaryVerifyResponse {
  success: boolean;
  /** Present when success:false — risk/policy demands a step-up (push/number-match). */
  requiresStepUp?: boolean;
  externalUsername: string;
  /** A capped sum of the risk flags' weights, not a probability: read `riskLevel` instead. */
  riskScore: number;
  /** How risky the risk engine found the sign-in (see {@link RiskLevel}); absent from older servers. */
  riskLevel?: RiskLevel;
  /** Present when success:true — the CONFIRMED LoginRequest id. */
  requestId?: string;
  /**
   * With `requiresStepUp`: this sign-in's id. Pass it as `parentCorrelationId` on the
   * `login.request` that steps it up, within 10 minutes. Absent from older servers.
   */
  correlationId?: string;
  /** "Why?" case code of this decision (`K7P-2QX`). */
  caseCode?: string;
  /** Why it needs a step-up (a fixed list, never a score); absent when it does not. */
  reasons?: RiskReason[];
}

export interface WebAuthnCredentialSummary {
  id: string;
  credentialId: string;
  deviceType: string | null;
  backedUp: boolean;
  label: string | null;
  createdAt: string;
  lastUsedAt: string | null;
}

export class WebAuthn {
  constructor(private readonly http: HttpClient) {}

  /**
   * Step 1 of registering a passkey: get options for `navigator.credentials.create()`.
   *
   * @example
   * const options = await tq.webauthn.registerOptions({ externalUsername: 'user@company.com' });
   * // send `options` to the browser, call navigator.credentials.create({ publicKey: options })
   */
  async registerOptions(options: WebAuthnRegisterOptionsRequest): Promise<WebAuthnRegistrationOptions> {
    return this.http.post<WebAuthnRegistrationOptions>('/webauthn/register/options', {
      externalUsername: options.externalUsername,
      ...(options.discoverable ? { discoverable: true } : {}),
      ...(options.approvalRequestId ? { approvalRequestId: options.approvalRequestId } : {}),
    });
  }

  /**
   * Step 2: verify the browser's registration response and store the credential.
   *
   * @example
   * const { verified, credentialId } = await tq.webauthn.registerVerify({
   *   externalUsername: 'user@company.com',
   *   response: browserRegistrationResponseJSON,
   *   label: 'MacBook Touch ID',
   * });
   */
  async registerVerify(options: WebAuthnRegisterVerifyRequest): Promise<WebAuthnRegisterVerifyResponse> {
    return this.http.post<WebAuthnRegisterVerifyResponse>('/webauthn/register/verify', {
      externalUsername: options.externalUsername,
      response: options.response,
      ...(options.label && { label: options.label }),
    });
  }

  /**
   * Step 1 of approving a pending login with a passkey: get options for
   * `navigator.credentials.get()`, scoped to a specific `requestId` (from
   * `tq.login.request()`).
   *
   * @example
   * const loginReq = await tq.login.request({ externalUsername: 'user@company.com', type: 'LOGIN' });
   * const options = await tq.webauthn.authenticateOptions({ requestId: loginReq.requestId });
   */
  async authenticateOptions(options: WebAuthnAuthenticateOptionsRequest): Promise<WebAuthnAuthenticationOptions> {
    return this.http.post<WebAuthnAuthenticationOptions>('/webauthn/login/options', {
      requestId: options.requestId,
    });
  }

  /**
   * Step 2: verify the browser's assertion — approves the LoginRequest on success.
   *
   * @example
   * const result = await tq.webauthn.authenticateVerify({
   *   requestId: loginReq.requestId,
   *   response: browserAuthenticationResponseJSON,
   * });
   */
  async authenticateVerify(options: WebAuthnAuthenticateVerifyRequest): Promise<WebAuthnAuthenticateVerifyResponse> {
    return this.http.post<WebAuthnAuthenticateVerifyResponse>('/webauthn/login/verify', {
      requestId: options.requestId,
      response: options.response,
    });
  }

  /**
   * Whether passwordless-primary (passkey) sign-in is on for your workspace
   * (`TenantPolicy.passwordlessLoginEnabled`). Ask before your sign-in page
   * shows its passkey button and passkey autofill: when it is off,
   * `primaryOptions` answers 403 `passwordless_login_disabled`. Read-only.
   *
   * @example
   * const { enabled } = await tq.webauthn.primaryAvailability();
   * res.render('sign-in', { showPasskey: enabled });
   */
  async primaryAvailability(): Promise<WebAuthnPrimaryAvailability> {
    const raw = await this.http.get<Partial<WebAuthnPrimaryAvailability>>('/webauthn/authenticate/primary/availability');
    const enabled = raw?.enabled === true;
    const uv = raw?.userVerification;
    return { enabled, userVerification: enabled && (uv === 'required' || uv === 'preferred') ? uv : null };
  }

  /**
   * Step 1 of a PASSWORDLESS-PRIMARY login: authenticate a user *from zero*
   * (no password, no prior `tq.login.request()`, no mobile device) with a
   * passkey registered via `registerOptions({ discoverable: true })`.
   *
   * Requires `TenantPolicy.passwordlessLoginEnabled` for the integration.
   * Returns `404 no_passkey_registered` if the user has no passkey — the
   * caller should then fall back to password login.
   *
   * Without `externalUsername` the options accept any passkey of your site
   * (for passkey autofill, `@touchque/web`'s `passkeys.autofill()`), and
   * `primaryVerify` names the user the passkey belongs to.
   *
   * @example
   * const { attemptId, options } = await tq.webauthn.primaryOptions({ externalUsername: 'user@company.com' });
   * // browser: const assertion = await navigator.credentials.get({ publicKey: options });
   * const forAutofill = await tq.webauthn.primaryOptions();
   */
  async primaryOptions(options: WebAuthnPrimaryOptionsRequest = {}): Promise<WebAuthnPrimaryOptionsResponse> {
    return this.http.post<WebAuthnPrimaryOptionsResponse>(
      '/webauthn/authenticate/primary/options',
      options.externalUsername ? { externalUsername: options.externalUsername } : {},
    );
  }

  /**
   * Step 2 of a passwordless-primary login: verify the browser assertion.
   *
   * On `success:true` the returned `requestId` is a CONFIRMED LoginRequest —
   * the login is done. On `success:false` with `requiresStepUp:true`, risk
   * or policy demands a second factor: start the normal `tq.login.request()`
   * / number-match flow instead of trusting this assertion alone, with the
   * answer's `correlationId` as its `parentCorrelationId`.
   *
   * Pass the end user's `clientIp` and `userAgent`, and what the page sent
   * (`deviceRiskRequestId`, `clientSignals`), as you would to `login.request`.
   * 503 `risk_unavailable` throws `TouchqueRiskUnavailableError`.
   *
   * @example
   * const r = await tq.webauthn.primaryVerify({ attemptId, response, clientIp: req.ip, userAgent: req.get('user-agent') });
   * if (r.requiresStepUp) {
   *   await tq.login.request({ externalUsername: r.externalUsername, type: 'LOGIN', parentCorrelationId: r.correlationId });
   * }
   */
  async primaryVerify(options: WebAuthnPrimaryVerifyRequest): Promise<WebAuthnPrimaryVerifyResponse> {
    return this.http.post<WebAuthnPrimaryVerifyResponse>('/webauthn/authenticate/primary/verify', {
      attemptId: options.attemptId,
      response: options.response,
      ...(options.clientIp && { clientIp: options.clientIp }),
      ...(options.userAgent && { userAgent: options.userAgent }),
      ...riskEvidenceBody(options),
    });
  }

  /**
   * List a user's registered WebAuthn credentials (labels/metadata only, no key material).
   */
  async listCredentials(options: { externalUsername: string }): Promise<{ credentials: WebAuthnCredentialSummary[] }> {
    return this.http.get<{ credentials: WebAuthnCredentialSummary[] }>('/webauthn/credentials', {
      externalUsername: options.externalUsername,
    });
  }

  /**
   * Remove a registered credential (e.g. the user lost that device).
   * Pass `externalUsername` so only that user's credential can be removed.
   */
  async deleteCredential(credentialRecordId: string, options: { externalUsername?: string } = {}): Promise<{ deleted: boolean }> {
    const query = options.externalUsername ? `?externalUsername=${encodeURIComponent(options.externalUsername)}` : '';
    return this.http.delete<{ deleted: boolean }>(`/webauthn/credentials/${encodeURIComponent(credentialRecordId)}${query}`);
  }
}
