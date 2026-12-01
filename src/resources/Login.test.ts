import { describe, test, expect, vi } from 'vitest';
import { Login } from './Login';
import { TouchqueRejectedError, TouchqueTimeoutError, TouchquePasskeyRequiredError } from '../errors';
import type { HttpClient } from '../core/HttpClient';

function fakeHttp() {
  return { post: vi.fn(), get: vi.fn(), delete: vi.fn() } as unknown as HttpClient;
}

describe('Login resource', () => {
  test('request() POSTs required fields and omits unset optional fields', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ requestId: 'req_1', message: 'ok', expiresAt: 't' });
    const login = new Login(http);

    await login.request({ externalUsername: 'a@b.com', type: 'LOGIN' });

    expect(http.post).toHaveBeenCalledWith('/login/request', { externalUsername: 'a@b.com', type: 'LOGIN' });
  });

  test('request() includes optional fields only when provided', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ requestId: 'req_1', message: 'ok', expiresAt: 't' });
    const login = new Login(http);

    await login.request({ externalUsername: 'a@b.com', type: 'WITHDRAW', referenceId: 'txn_1', requireBiometric: true });

    expect(http.post).toHaveBeenCalledWith('/login/request', {
      externalUsername: 'a@b.com',
      type: 'WITHDRAW',
      referenceId: 'txn_1',
      requireBiometric: true,
    });
  });

  test('request() sends challengeDigits only as 2 or 3', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ requestId: 'req_1', message: 'ok', expiresAt: 't' });
    const login = new Login(http);

    await login.request({ externalUsername: 'a@b.com', type: 'LOGIN', requireNumberMatch: true, challengeDigits: 3 });
    expect(http.post).toHaveBeenLastCalledWith('/login/request', { externalUsername: 'a@b.com', type: 'LOGIN', requireNumberMatch: true, challengeDigits: 3 });
    await login.request({ externalUsername: 'a@b.com', type: 'LOGIN', challengeDigits: 4 as never });
    expect(http.post).toHaveBeenLastCalledWith('/login/request', { externalUsername: 'a@b.com', type: 'LOGIN' });
  });

  test('request() forwards transaction details for the approval screen', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ requestId: 'req_1', message: 'ok', expiresAt: 't' });
    const login = new Login(http);

    await login.request({
      externalUsername: 'a@b.com',
      type: 'WITHDRAW',
      clientIp: '203.0.113.7',
      userAgent: 'Mozilla/5.0',
      details: { Amount: '1,250.00 USD', Recipient: 'Jane Doe' },
    });

    expect(http.post).toHaveBeenCalledWith('/login/request', {
      externalUsername: 'a@b.com',
      type: 'WITHDRAW',
      clientIp: '203.0.113.7',
      userAgent: 'Mozilla/5.0',
      details: { Amount: '1,250.00 USD', Recipient: 'Jane Doe' },
    });
  });

  test('request() sends deviceRiskRequestId whenever it is a string, \'\' included, cut to 64 characters', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ requestId: 'req_1', message: 'ok', expiresAt: 't' });
    const login = new Login(http);

    await login.request({ externalUsername: 'a@b.com', type: 'LOGIN', deviceRiskRequestId: '' });
    expect(http.post).toHaveBeenLastCalledWith('/login/request', { externalUsername: 'a@b.com', type: 'LOGIN', deviceRiskRequestId: '' });
    await login.request({ externalUsername: 'a@b.com', type: 'LOGIN', deviceRiskRequestId: `dre_${'x'.repeat(100)}` });
    expect((http.post as any).mock.calls.at(-1)[1].deviceRiskRequestId).toBe(`dre_${'x'.repeat(60)}`);
    await login.request({ externalUsername: 'a@b.com', type: 'LOGIN', deviceRiskRequestId: undefined });
    await login.request({ externalUsername: 'a@b.com', type: 'LOGIN', deviceRiskRequestId: null as never });
    await login.request({ externalUsername: 'a@b.com', type: 'LOGIN', deviceRiskRequestId: 42 as never });
    for (const call of (http.post as any).mock.calls.slice(-3)) expect(call[1]).toEqual({ externalUsername: 'a@b.com', type: 'LOGIN' });
  });

  test('request() sends parentCorrelationId and passkeyCapable: true only when given; never a platform-only field', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ requestId: 'req_1', message: 'ok', expiresAt: 't', riskLevel: 'medium' });
    const login = new Login(http);

    const res = await login.request({ externalUsername: 'a@b.com', type: 'LOGIN', parentCorrelationId: 'rc-12345678', passkeyCapable: true });
    expect(http.post).toHaveBeenLastCalledWith('/login/request', { externalUsername: 'a@b.com', type: 'LOGIN', parentCorrelationId: 'rc-12345678', passkeyCapable: true });
    expect(res.riskLevel).toBe('medium');
    await login.request({ externalUsername: 'a@b.com', type: 'LOGIN', parentCorrelationId: '', passkeyCapable: false });
    expect(http.post).toHaveBeenLastCalledWith('/login/request', { externalUsername: 'a@b.com', type: 'LOGIN' });
    // requestedBy and riskPolicy are Touchque's own platform's: the SDK never sends them.
    await login.request({ externalUsername: 'a@b.com', type: 'LOGIN', requestedBy: { kind: 'system' }, riskPolicy: { critical: true } } as never);
    expect(http.post).toHaveBeenLastCalledWith('/login/request', { externalUsername: 'a@b.com', type: 'LOGIN' });
  });

  test('request() passes through telemetryToken when the integration has behavioral biometrics enabled', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ requestId: 'req_1', message: 'ok', expiresAt: 't', telemetryToken: 'tok_abc' });
    const login = new Login(http);

    const result = await login.request({ externalUsername: 'a@b.com', type: 'LOGIN' });

    expect(result.telemetryToken).toBe('tok_abc');
  });

  test('request() omits telemetryToken when the integration has not opted in', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ requestId: 'req_1', message: 'ok', expiresAt: 't' });
    const login = new Login(http);

    const result = await login.request({ externalUsername: 'a@b.com', type: 'LOGIN' });

    expect(result.telemetryToken).toBeUndefined();
  });

  test('status() GETs /login/status/:requestId', async () => {
    const http = fakeHttp();
    (http.get as any).mockResolvedValue({ status: 'PENDING' });
    const login = new Login(http);

    const result = await login.status('req_1');

    expect(http.get).toHaveBeenCalledWith('/login/status/req_1');
    expect(result.status).toBe('PENDING');
  });

  test('waitForApproval() resolves { approved: true } once status flips to CONFIRMED', async () => {
    const http = fakeHttp();
    (http.get as any).mockResolvedValueOnce({ status: 'PENDING' }).mockResolvedValueOnce({ status: 'CONFIRMED' });
    const login = new Login(http);

    const result = await login.waitForApproval({ requestId: 'req_1', pollInterval: 1 });

    expect(result).toEqual({ approved: true, status: 'CONFIRMED' });
  });

  test('waitForApproval() throws TouchqueRejectedError when status becomes REJECTED', async () => {
    const http = fakeHttp();
    (http.get as any).mockResolvedValue({ status: 'REJECTED' });
    const login = new Login(http);

    await expect(login.waitForApproval({ requestId: 'req_1', pollInterval: 1 })).rejects.toThrow(TouchqueRejectedError);
  });

  test('waitForApproval() throws TouchqueTimeoutError when the timeout elapses with no resolution', async () => {
    const http = fakeHttp();
    (http.get as any).mockResolvedValue({ status: 'PENDING' });
    const login = new Login(http);

    await expect(login.waitForApproval({ requestId: 'req_1', timeout: 5, pollInterval: 2 })).rejects.toThrow(
      TouchqueTimeoutError,
    );
  });

  test('verify() composes request() + waitForApproval() and surfaces the requestId/challengeCode', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ requestId: 'req_9', message: 'ok', expiresAt: 't', challengeCode: '42' });
    (http.get as any).mockResolvedValue({ status: 'CONFIRMED' });
    const login = new Login(http);

    const result = await login.verify({ externalUsername: 'a@b.com', type: 'LOGIN', pollInterval: 1 });

    expect(result).toEqual({ approved: true, status: 'CONFIRMED', requestId: 'req_9', challengeCode: '42' });
  });

  test('approveWithRecoveryCode() POSTs to /login/recovery', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ success: true, message: 'approved' });
    const login = new Login(http);

    const result = await login.approveWithRecoveryCode({ requestId: 'req_1', code: 'ABCD-1234' });

    expect(http.post).toHaveBeenCalledWith('/login/recovery', { requestId: 'req_1', code: 'ABCD-1234' });
    expect(result.success).toBe(true);
  });

  test('reportFraud() POSTs the reason and note to /login/:id/report-fraud', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ reported: true, alreadyReported: false, requestId: 'req/1' });
    const login = new Login(http);

    const result = await login.reportFraud('req/1', { reason: 'chargeback', note: 'Disputed by card holder' });

    expect(http.post).toHaveBeenCalledWith('/login/req%2F1/report-fraud', { reason: 'chargeback', note: 'Disputed by card holder' });
    expect(result.alreadyReported).toBe(false);
  });

  test('reportFraud() sends an empty body by default and needs an id', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ reported: true, alreadyReported: true, requestId: 'req_1' });
    const login = new Login(http);

    await login.reportFraud('req_1');
    expect(http.post).toHaveBeenCalledWith('/login/req_1/report-fraud', {});
    await expect(login.reportFraud('')).rejects.toThrow('request id');
  });
});

describe('Login — phishing-resistant policy', () => {
  test('verify() throws TouchquePasskeyRequiredError at once (no 30 s polling) when a passkey is required', async () => {
    const { TouchquePasskeyRequiredError } = await import('../errors');
    const http = { post: vi.fn(async () => ({ requestId: 'req_p', message: 'Request sent', expiresAt: 't', requiresPasskey: true })), get: vi.fn() } as unknown as HttpClient;
    const login = new Login(http);
    const err = await login.verify({ externalUsername: 'a@b.com', type: 'WITHDRAW' }).catch((e) => e);
    expect(err).toBeInstanceOf(TouchquePasskeyRequiredError);
    expect(err.requestId).toBe('req_p');
    expect((http as any).get).not.toHaveBeenCalled();
  });
  test('waitForApproval / verify stop polling when the request moves to a passkey mid-flight (Vishing Shield)', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ requestId: 'req_1', message: 'ok', expiresAt: 't' });
    (http.get as any)
      .mockResolvedValueOnce({ status: 'PENDING' })
      .mockResolvedValue({ status: 'PENDING', requiresPasskey: true });
    const login = new Login(http);
    const err = await login.verify({ externalUsername: 'a@b.com', type: 'LOGIN', pollInterval: 1, timeout: 5000 }).catch((e) => e);
    expect(err).toBeInstanceOf(TouchquePasskeyRequiredError);
    expect(err).toMatchObject({ requestId: 'req_1', reason: 'step_up' });
    expect(http.get).toHaveBeenCalledTimes(2);
  });

  test('consume() POSTs to /login/:id/consume with an empty body', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ consumed: true, requestId: 'req/1', externalUsername: 'a@b.com', type: 'LOGIN' });
    const login = new Login(http);

    const res = await login.consume('req/1');

    expect(http.post).toHaveBeenCalledWith('/login/req%2F1/consume', {});
    expect(res).toMatchObject({ consumed: true, externalUsername: 'a@b.com' });
  });
});

describe('Touchque Device Risk pass-through', () => {
  test('login.request and risk.check pass deviceRiskRequestId (and deviceRisk) through untouched', async () => {
    const { Risk } = await import('./Risk');
    const RID = `dre_${'a'.repeat(22)}`;
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ prompt: true, reasons: [], requestId: 'r1', status: 'PENDING' });
    await new Risk(http).check({ externalUsername: 'a@b.com', deviceRiskRequestId: RID });
    expect(http.post).toHaveBeenLastCalledWith('/risk/check', { externalUsername: 'a@b.com', deviceRiskRequestId: RID });
    await new Login(http).request({ externalUsername: 'a@b.com', type: 'LOGIN', deviceRiskRequestId: RID, deviceRisk: 'REPORT' } as never).catch(() => null);
    expect((http.post as any).mock.calls.at(-1)[1]).toMatchObject({ deviceRiskRequestId: RID, deviceRisk: 'REPORT' });
  });
});
