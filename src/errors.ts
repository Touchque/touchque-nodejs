// src/errors.ts
// Custom error classes for the Touchque SDK

import { TouchqueErrorData } from './types';

/**
 * Base error class for all Touchque SDK errors.
 */
export class TouchqueError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TouchqueError';
  }
}

/**
 * Thrown when the Touchque API returns a non-2xx HTTP response.
 * Contains the HTTP status code and the raw API error data.
 */
export class TouchqueAPIError extends TouchqueError {
  public readonly status: number;
  public readonly code: string | undefined;
  public readonly data: TouchqueErrorData;
  /**
   * The code to show the user ("Tell support: 7K2-P9Q-XMB"): a refusal's "Why?" case code
   * (`K7P-2QX`), or a 5xx answer's error code (9 characters, XXX-XXX-XXX); undefined when the
   * answer has none.
   */
  public readonly caseCode: string | undefined;
  /** The call's `X-Request-Id` (Touchque's, else the one the SDK sent): log it; searchable in the dashboard. */
  public readonly requestId: string | undefined;

  constructor(status: number, data: TouchqueErrorData) {
    const message = data.message || data.error || `Touchque API Error: HTTP ${status}`;
    super(message);
    this.name = 'TouchqueAPIError';
    this.status = status;
    this.code = data.code;
    this.data = data;
    this.caseCode = typeof data.caseCode === 'string' ? data.caseCode : undefined;
    this.requestId = typeof data.requestId === 'string' ? data.requestId : undefined;
  }
}

/**
 * The organization behind your workspace cannot use this feature here (HTTP
 * 403). `reason`:
 * - `not_in_plan` — the feature is not in its plan (`feature_not_in_plan`):
 *   Touchque turns modules on, so ask Touchque support (support.touchque.com);
 * - `read_only` — it is being turned off (`feature_read_only`): reads still
 *   work for 14 days, changes are refused;
 * - `off` — it is switched off on this Touchque deployment (`feature_off`).
 * `feature` is the catalog id (`device_risk`, `ai_agents`, `mobile_sdk`, `ciam`…).
 * Extends TouchqueAPIError, so existing `catch` blocks still see it; catch one
 * of the three subclasses to tell them apart.
 */
export class TouchqueFeatureError extends TouchqueAPIError {
  public readonly feature: string | undefined;
  public readonly reason: 'not_in_plan' | 'read_only' | 'off';

  constructor(status: number, data: TouchqueErrorData, reason: 'not_in_plan' | 'read_only' | 'off') {
    super(status, data);
    this.name = 'TouchqueFeatureError';
    this.feature = typeof data.feature === 'string' ? data.feature : undefined;
    this.reason = reason;
  }
}

/** `feature_not_in_plan`: the feature is not in the organization's plan. */
export class TouchqueFeatureNotInPlanError extends TouchqueFeatureError {
  constructor(status: number, data: TouchqueErrorData) {
    super(status, data, 'not_in_plan');
    this.name = 'TouchqueFeatureNotInPlanError';
  }
}

/** `feature_read_only`: the feature is being turned off; reads work, changes are refused. */
export class TouchqueFeatureReadOnlyError extends TouchqueFeatureError {
  constructor(status: number, data: TouchqueErrorData) {
    super(status, data, 'read_only');
    this.name = 'TouchqueFeatureReadOnlyError';
  }
}

/** `feature_off`: the feature is switched off on this Touchque deployment. */
export class TouchqueFeatureOffError extends TouchqueFeatureError {
  constructor(status: number, data: TouchqueErrorData) {
    super(status, data, 'off');
    this.name = 'TouchqueFeatureOffError';
  }
}

/**
 * `code` values of refusals a risk-aware integration branches on (`TouchqueAPIError.code`, and the
 * `reason` of an offline code that was not approved). Others exist: treat a code you do not know as
 * a refusal. New codes are added in minor versions.
 */
export const TouchqueErrorCodes = {
  /**
   * 503: Touchque's risk check could not answer and your workspace's setting for that
   * (`riskCheckUnavailable`) refuses this sign-in. Retryable: `TouchqueRiskUnavailableError`.
   */
  RISK_UNAVAILABLE: 'risk_unavailable',
  /** 403: your workspace accepts only a phone that proved it runs the genuine app (attestation) here. */
  PHONE_NOT_ATTESTED: 'phone_not_attested',
  /** 403: only a passkey may approve this; `reason` `'action'` (one of your Touchque Actions) or `'risk'` (the risk check). */
  PASSKEY_REQUIRED: 'passkey_required',
  /** 403: refused; `reason` says by what: `'action'` (one of your Touchque Actions), `'risk'`, `'geo_policy'`, `'access_policy'`, `'provisional'`… */
  BLOCKED: 'blocked',
  /** 400: `requestedBy` is for Touchque's own platform only; the SDKs never send it. */
  REQUESTED_BY_NOT_ALLOWED: 'requested_by_not_allowed',
} as const;

/**
 * Touchque's risk check could not answer and your workspace's "When the risk check cannot
 * answer" setting (`riskCheckUnavailable`: refuse, or refuse for critical actions) refuses this
 * sign-in (HTTP 503 `risk_unavailable`). Nothing was sent to the phone. Retryable: try again after
 * `retryAfter` seconds; show `caseCode` if it keeps happening. Extends TouchqueAPIError.
 */
export class TouchqueRiskUnavailableError extends TouchqueAPIError {
  /** Seconds to wait before trying again (the API's `retryAfter`, else 30). */
  public readonly retryAfter: number;
  /** Always true: the same call can succeed once the risk check answers again. */
  public readonly retryable = true;

  constructor(status: number, data: TouchqueErrorData) {
    super(status, data);
    this.name = 'TouchqueRiskUnavailableError';
    this.retryAfter = typeof data.retryAfter === 'number' && Number.isFinite(data.retryAfter) && data.retryAfter > 0 ? data.retryAfter : 30;
  }
}

/**
 * The API error for an answer: TouchqueRiskUnavailableError for `risk_unavailable`, a
 * TouchqueFeatureError subclass for the three feature codes, else TouchqueAPIError.
 */
export function apiError(status: number, data: TouchqueErrorData): TouchqueAPIError {
  if (data.code === TouchqueErrorCodes.RISK_UNAVAILABLE || data.error === TouchqueErrorCodes.RISK_UNAVAILABLE) {
    return new TouchqueRiskUnavailableError(status, data);
  }
  switch (data.error) {
    case 'feature_not_in_plan': return new TouchqueFeatureNotInPlanError(status, data);
    case 'feature_read_only': return new TouchqueFeatureReadOnlyError(status, data);
    case 'feature_off': return new TouchqueFeatureOffError(status, data);
    default: return new TouchqueAPIError(status, data);
  }
}

/**
 * Thrown when a request never reached Touchque at all — no HTTP response
 * was received (connection refused, DNS failure, client-side timeout).
 * Distinct from TouchqueAPIError, which means Touchque DID respond, just
 * with a non-2xx status. A TouchqueNetworkError is generally safe to
 * retry; a TouchqueAPIError often is not (e.g. a validation error will
 * fail again identically).
 */
export class TouchqueNetworkError extends TouchqueError {
  public readonly code: string | undefined;
  /** The `X-Request-Id` the SDK sent, when the request got that far: log it. */
  public readonly requestId: string | undefined;

  constructor(message: string, code?: string, requestId?: string) {
    super(`Touchque: network request failed${code ? ` (${code})` : ''} — ${message}`);
    this.name = 'TouchqueNetworkError';
    this.code = code;
    this.requestId = requestId;
  }
}

/**
 * Thrown when the waitForApproval() polling method times out
 * before the user approves or rejects the request.
 */
export class TouchqueTimeoutError extends TouchqueError {
  public readonly requestId: string;

  constructor(requestId: string, timeoutMs: number) {
    super(
      `Touchque: Request '${requestId}' was not approved within ${timeoutMs / 1000}s. ` +
      `The user did not respond in time.`
    );
    this.name = 'TouchqueTimeoutError';
    this.requestId = requestId;
  }
}

/**
 * Thrown when a login request is explicitly rejected by the user.
 */
export class TouchqueRejectedError extends TouchqueError {
  public readonly requestId: string;

  constructor(requestId: string) {
    super(
      `Touchque: Request '${requestId}' was rejected by the user.`
    );
    this.name = 'TouchqueRejectedError';
    this.requestId = requestId;
  }
}

/**
 * Thrown when webhook signature verification fails.
 * This means the incoming webhook is not from Touchque (potential forgery).
 */
export class TouchqueWebhookSignatureError extends TouchqueError {
  constructor() {
    super(
      'Touchque: Webhook signature verification failed. ' +
      'This request did not come from Touchque or the payload was tampered.'
    );
    this.name = 'TouchqueWebhookSignatureError';
  }
}

/**
 * Thrown when a correctly signed webhook has already been accepted once (same
 * `jti`). Usually a Touchque retry of a delivery you already processed —
 * answer 200 so it stops, but do not run your side effects again. Extends
 * `TouchqueWebhookSignatureError`, so existing `catch` blocks still reject it.
 */
export class TouchqueWebhookReplayError extends TouchqueWebhookSignatureError {
  readonly jti: string;
  constructor(jti: string) {
    super();
    this.message = 'Touchque: This webhook (jti) was already accepted.';
    this.name = 'TouchqueWebhookReplayError';
    this.jti = jti;
  }
}

/**
 * Thrown when SDK is used before being properly configured.
 */
export class TouchqueConfigError extends TouchqueError {
  constructor(message: string) {
    super(`Touchque Config Error: ${message}`);
    this.name = 'TouchqueConfigError';
  }
}

/**
 * Thrown by `login.verify()` when the workspace requires a phishing-resistant
 * factor for this action: no push was sent. Approve `requestId` with a passkey
 * in the browser (`@touchque/web` `passkeys.approveLogin({ requestId })`, relayed
 * by `touchqueRouter`'s `/passkey/login/*` routes), then check `login.status()`.
 */
export class TouchquePasskeyRequiredError extends TouchqueError {
  public readonly requestId: string;
  /**
   * `policy`: a phishing-resistant policy, no push was sent.
   * `step_up`: the push was tapped while the user was on a call (Vishing
   * Shield); the request is still open and waits for a passkey in the browser.
   */
  public readonly reason: 'policy' | 'step_up';

  constructor(requestId: string, reason: 'policy' | 'step_up' = 'policy') {
    super(reason === 'step_up'
      ? `Touchque: Request '${requestId}' must now be approved with a passkey: the user approved on the phone during a call.`
      : `Touchque: Request '${requestId}' must be approved with a passkey (phishing-resistant policy); no push was sent.`);
    this.name = 'TouchquePasskeyRequiredError';
    this.requestId = requestId;
    this.reason = reason;
  }
}

/**
 * An AI agent's approval ended without a usable approval: the person
 * rejected it (`rejected`), the risk engine refused it (`blocked`), it was
 * taken back after a call (`revoked`), it expired (`expired`), it was
 * approved too long ago to use (`stale`) or it was already used (`redeemed`).
 */
export class TouchqueApprovalError extends TouchqueError {
  public readonly approvalId: string;
  public readonly status: string;
  public readonly reason: string | undefined;

  constructor(approvalId: string, status: string, reason?: string) {
    super(`Touchque: approval '${approvalId}' is ${status}${reason ? ` (${reason})` : ''}.`);
    this.name = 'TouchqueApprovalError';
    this.approvalId = approvalId;
    this.status = status;
    this.reason = reason;
  }
}

/**
 * An approval token does not say what you are about to execute (another
 * person, action type, amount, recipient…), or it is not a valid token from
 * Touchque. Do not execute.
 */
export class TouchqueApprovalMismatchError extends TouchqueError {
  constructor(message: string) {
    super(`Touchque: ${message}`);
    this.name = 'TouchqueApprovalMismatchError';
  }
}
