// src/resources/riskEvidence.ts (internal, not exported from the package)
// The end user's evidence every assessing call sends the same way: login.request,
// risk.check, the offline QR and code, passkey sign-in and recovery.

import { RiskEvidenceOptions, SecurityChanges } from '../types';

/** The longest Device risk identification Touchque reads (a `dre_` id is 26 characters). */
export const DEVICE_RISK_REQUEST_ID_MAX = 64;

/** Dates go out as ISO 8601; strings and epoch milliseconds as given. */
export function securityChangesBody(changes: SecurityChanges): Record<string, string | number> {
  const out: Record<string, string | number> = {};
  for (const [kind, at] of Object.entries(changes)) {
    if (at !== undefined && at !== null) out[kind] = at instanceof Date ? at.toISOString() : at;
  }
  return out;
}

/**
 * The page's Device risk identification as it goes to the API: whenever it is a string, `''`
 * included (the page should have carried one: `device_identification_missing`), cut to 64
 * characters. Anything else is left out: the page has no tag.
 */
export function deviceRiskRequestIdOf(value: unknown): string | undefined {
  return typeof value === 'string' ? value.slice(0, DEVICE_RISK_REQUEST_ID_MAX) : undefined;
}

/** The evidence fields of a request body, each only when given. */
export function riskEvidenceBody(options: RiskEvidenceOptions): Record<string, unknown> {
  const deviceRiskRequestId = deviceRiskRequestIdOf(options.deviceRiskRequestId);
  return {
    ...(options.clientSignals && { clientSignals: options.clientSignals }),
    ...(options.deviceRisk && { deviceRisk: options.deviceRisk }),
    ...(deviceRiskRequestId !== undefined && { deviceRiskRequestId }),
    ...(options.context && { context: options.context }),
    ...(options.securityChanges && { securityChanges: securityChangesBody(options.securityChanges) }),
  };
}
