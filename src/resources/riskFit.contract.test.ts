// The risk-fit contract against the shared fake API (testing/fake-touchque-api.mjs) and the Node
// fake (testing/fakeApi.ts): what each call sends (read back from the fake's records) and what
// the SDK makes of the answers: riskLevel, correlation ids, the page's Device risk
// identification ('' included, cut to 64), the evidence of the offline QR and code, passkey
// sign-in and recovery, and the new refusals.
import { describe, test, expect, beforeAll, beforeEach, afterAll } from 'vitest';
import { spawn, type ChildProcess } from 'node:child_process';
import { resolve } from 'node:path';
import { Touchque, TouchqueAPIError, TouchqueRiskUnavailableError } from '../index';
import { startFakeApi } from '../testing/fakeApi';

const USER = 'jane@acme.com';
const LONG_ID = `dre_${'z'.repeat(90)}`;
let fake: ChildProcess;
let base = '';
let tq: Touchque;

const control = (path: string, body: Record<string, unknown> = {}) =>
  fetch(`${base}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then((r) => r.json());
const read = (path: string) => fetch(`${base}${path}`).then((r) => r.json());
/** The body of the last call to `path`, as the fake received it. */
const lastBody = async (path: string) => ((await read('/__test/calls')) as Array<{ path: string; body: Record<string, unknown> }>).filter((c) => c.path === path).at(-1)?.body;
const lastRequest = async () => ((await read('/__test/requests')) as Array<Record<string, unknown>>).at(-1)!;

beforeAll(async () => {
  fake = spawn(process.execPath, [resolve(__dirname, '../../testing/fake-touchque-api.mjs')], { stdio: ['ignore', 'pipe', 'inherit'] });
  const port = await new Promise<number>((res, rej) => {
    fake.once('error', rej);
    fake.stdout!.once('data', (chunk) => res(JSON.parse(String(chunk).split('\n')[0]).port));
  });
  base = `http://127.0.0.1:${port}`;
  tq = new Touchque({ apiKey: 'tq_test_key', apiSecret: 'test_secret', baseUrl: base });
});
afterAll(() => { fake?.kill(); });
beforeEach(async () => {
  await control('/__test/reset');
  await control('/__test/link', { user: USER });
});

describe('login.request and risk.check (shared fake)', () => {
  test('the page\'s identification goes whenever it is a string: \'\' as it is, a long one cut to 64', async () => {
    const empty = await tq.login.request({ externalUsername: USER, type: 'LOGIN', deviceRiskRequestId: '' });
    expect(await lastBody('/login/request')).toEqual({ externalUsername: USER, type: 'LOGIN', deviceRiskRequestId: '' });
    expect(empty.riskLevel).toBe('low');
    expect((await lastRequest()).deviceRiskRequestId).toBe('');
    await tq.login.request({ externalUsername: USER, type: 'LOGIN', deviceRiskRequestId: LONG_ID });
    expect((await lastRequest()).deviceRiskRequestId).toBe(LONG_ID.slice(0, 64));
    await tq.risk.check({ externalUsername: USER, deviceRiskRequestId: '' });
    expect(await read('/__test/last-check')).toEqual({ externalUsername: USER, deviceRiskRequestId: '' });
  });

  test('the silent check\'s correlationId links the push that follows; a made-up one is ignored', async () => {
    const risk = await tq.risk.check({ externalUsername: USER, browserProof: 'p' });
    expect(risk.prompt).toBe(true);
    expect(risk.correlationId).toMatch(/^[A-Za-z0-9._:-]{8,128}$/);
    await tq.login.request({ externalUsername: USER, type: 'LOGIN', parentCorrelationId: risk.correlationId, passkeyCapable: true });
    expect(await lastBody('/login/request')).toEqual({ externalUsername: USER, type: 'LOGIN', parentCorrelationId: risk.correlationId, passkeyCapable: true });
    expect(await lastRequest()).toMatchObject({ parentCorrelationId: risk.correlationId, passkeyCapable: true });
    await tq.login.request({ externalUsername: USER, type: 'LOGIN', parentCorrelationId: 'not-one-of-mine-0001' });
    expect(await lastRequest()).toMatchObject({ parentCorrelationId: null, passkeyCapable: false });
    // Another user's check does not link this user's push.
    await control('/__test/link', { user: 'bob@acme.com' });
    const bobs = await tq.risk.check({ externalUsername: 'bob@acme.com' });
    await tq.login.request({ externalUsername: USER, type: 'LOGIN', parentCorrelationId: bobs.correlationId });
    expect((await lastRequest()).parentCorrelationId).toBeNull();
  });

  test('riskLevel is on the answer and on the status; platform-only fields are never sent', async () => {
    await control('/__test/opts', { riskLevel: 'high' });
    const sent = await tq.login.request({ externalUsername: USER, type: 'LOGIN', requestedBy: { kind: 'system' }, riskPolicy: { critical: true } } as never);
    expect(sent.riskLevel).toBe('high');
    expect(await lastBody('/login/request')).toEqual({ externalUsername: USER, type: 'LOGIN' });
    expect((await tq.login.status(sent.requestId)).riskLevel).toBe('high');
  });

  test('no verdict: the push is refused retryably (risk_unavailable), the silent check asks', async () => {
    await control('/__test/opts', { riskUnavailable: true });
    const err = await tq.login.request({ externalUsername: USER, type: 'LOGIN' }).catch((e) => e);
    expect(err).toBeInstanceOf(TouchqueRiskUnavailableError);
    expect(err).toBeInstanceOf(TouchqueAPIError);
    expect(err).toMatchObject({ status: 503, code: 'risk_unavailable', retryAfter: 30, retryable: true, caseCode: 'REF-USE' });
    const risk = await tq.risk.check({ externalUsername: USER });
    expect(risk).toMatchObject({ prompt: true, reasons: [{ code: 'checks_incomplete' }] });
    expect(risk.correlationId).toBeTruthy();
  });

  test('an Action\'s refusal is blocked with reason action', async () => {
    await control('/__test/opts', { actionDeny: true });
    const err = await tq.login.request({ externalUsername: USER, type: 'LOGIN' }).catch((e) => e);
    expect(err).toBeInstanceOf(TouchqueAPIError);
    expect(err).toMatchObject({ status: 403, code: 'blocked', data: { reason: 'action' }, caseCode: 'REF-USE' });
  });
});

describe('the offline QR and code (shared fake)', () => {
  test('they carry the page\'s evidence and answer caseCode, reasons and riskLevel', async () => {
    const evidence = { deviceRiskRequestId: '', clientSignals: 'cs1', deviceRisk: 'REPORT', securityChanges: { password: '2026-11-20T08:00:00.000Z' }, context: { plan: 'pro' } };
    const ch = await tq.offline.challenge({ externalUsername: USER, type: 'SEND_MONEY', details: { Amount: '5' }, requireNumberMatch: true, ...evidence });
    expect(await lastBody('/offline/challenge')).toEqual({ externalUsername: USER, type: 'SEND_MONEY', details: { Amount: '5' }, requireNumberMatch: true, ...evidence });
    expect(ch).toMatchObject({ challengeCode: '47', caseCode: 'QRC-2QX', riskLevel: 'low', reasons: [{ code: 'critical_action' }] });
    const ok = await tq.offline.verifyTotp({ externalUsername: USER, code: '123456', userAgent: 'UA', deviceRiskRequestId: LONG_ID });
    expect(await lastBody('/offline/totp/verify')).toEqual({ externalUsername: USER, code: '123456', userAgent: 'UA', deviceRiskRequestId: LONG_ID.slice(0, 64) });
    expect(ok).toEqual({ approved: true, externalUsername: USER, caseCode: 'TTP-2QX', riskLevel: 'low' });
  });

  test('refusals: passkey_required with what asked, phone_not_attested, blocked by an Action, risk_unavailable', async () => {
    await control('/__test/opts', { passkeyRequired: 'action' });
    expect(await tq.offline.verifyTotp({ externalUsername: USER, code: '123456' })).toMatchObject({ approved: false, reason: 'passkey_required', detail: 'action', caseCode: 'REF-USE' });
    await expect(tq.offline.challenge({ externalUsername: USER, type: 'LOGIN' })).rejects.toMatchObject({ status: 403, code: 'passkey_required', data: { reason: 'action' } });
    await control('/__test/opts', { passkeyRequired: null, phoneNotAttested: true });
    expect(await tq.offline.verifyTotp({ externalUsername: USER, code: '123456' })).toMatchObject({ approved: false, reason: 'phone_not_attested' });
    await expect(tq.offline.challenge({ externalUsername: USER, type: 'LOGIN' })).rejects.toMatchObject({ status: 403, code: 'phone_not_attested' });
    await expect(tq.offline.issueDevicePack({ externalUsername: USER, scope: { id: 'pc-1', name: 'LAPTOP' }, account: 'jane' })).rejects.toMatchObject({ status: 403, code: 'phone_not_attested' });
    await control('/__test/opts', { phoneNotAttested: null, actionDeny: true });
    expect(await tq.offline.verifyTotp({ externalUsername: USER, code: '123456' })).toMatchObject({ approved: false, reason: 'blocked', detail: 'action' });
    await control('/__test/opts', { actionDeny: null, riskUnavailable: true });
    await expect(tq.offline.verifyTotp({ externalUsername: USER, code: '123456' })).rejects.toBeInstanceOf(TouchqueRiskUnavailableError);
    await expect(tq.offline.challenge({ externalUsername: USER, type: 'LOGIN' })).rejects.toBeInstanceOf(TouchqueRiskUnavailableError);
  });

  test('a passkey the risk check asks for refuses the QR and the code only for a passkey-capable call', async () => {
    await control('/__test/opts', { passkeyRequired: 'risk' });
    expect(await tq.offline.verifyTotp({ externalUsername: USER, code: '123456', passkeyCapable: true })).toMatchObject({ approved: false, reason: 'passkey_required', detail: 'risk' });
    expect(await lastBody('/offline/totp/verify')).toMatchObject({ passkeyCapable: true });
    await expect(tq.offline.challenge({ externalUsername: USER, type: 'LOGIN', passkeyCapable: true })).rejects.toMatchObject({ status: 403, code: 'passkey_required', data: { reason: 'risk' } });
    expect(await lastBody('/offline/challenge')).toMatchObject({ passkeyCapable: true });
    expect(await tq.offline.verifyTotp({ externalUsername: USER, code: '123456' })).toMatchObject({ approved: true });
    expect(await tq.offline.challenge({ externalUsername: USER, type: 'LOGIN' })).toMatchObject({ challengeCode: '47', reasons: [{ code: 'passkey_unavailable' }] });
    expect(await lastBody('/offline/challenge')).not.toHaveProperty('passkeyCapable');
  });
});

describe('passkeyCapable on the push (shared fake)', () => {
  test('under a risk check that asks for a passkey: passkey-capable and a passkey waits for it, anything else keeps the number', async () => {
    await control('/__test/opts', { riskPasskey: true });
    expect(await tq.login.request({ externalUsername: USER, type: 'LOGIN', passkeyCapable: true })).toMatchObject({ challengeCode: '47', reasons: [{ code: 'passkey_unavailable' }] });
    await control('/__test/passkey', { user: USER });
    expect(await tq.login.request({ externalUsername: USER, type: 'LOGIN' })).toMatchObject({ challengeCode: '47', reasons: [{ code: 'passkey_unavailable' }] });
    const passkey = await tq.login.request({ externalUsername: USER, type: 'LOGIN', passkeyCapable: true });
    expect(passkey).toMatchObject({ requiresPasskey: true, reasons: [{ code: 'engine_passkey' }] });
    expect(passkey.challengeCode).toBeUndefined();
    expect(await lastRequest()).toMatchObject({ passkeyCapable: true });
  });
});

describe('passkey sign-in and recovery (shared fake)', () => {
  test('a passkey sign-in sends the evidence; success has riskLevel, a step-up names its correlationId for the push', async () => {
    const { credentialId } = (await control('/__test/passkey', { user: USER })) as { credentialId: string };
    const first = await tq.webauthn.primaryOptions({ externalUsername: USER });
    const signedIn = await tq.webauthn.primaryVerify({ attemptId: first.attemptId, response: { id: credentialId }, clientIp: '203.0.113.7', userAgent: 'UA', deviceRiskRequestId: 'dre_x', clientSignals: 'cs1' });
    expect(await lastBody('/webauthn/authenticate/primary/verify')).toEqual({ attemptId: first.attemptId, response: { id: credentialId }, clientIp: '203.0.113.7', userAgent: 'UA', deviceRiskRequestId: 'dre_x', clientSignals: 'cs1' });
    expect(signedIn).toMatchObject({ success: true, externalUsername: USER, riskLevel: 'low', caseCode: 'PKY-2QX' });
    expect(signedIn.correlationId).toBeUndefined();
    expect((await tq.login.status(signedIn.requestId!)).status).toBe('CONFIRMED');

    await control('/__test/opts', { passkeyStepUp: true });
    const autofill = await tq.webauthn.primaryOptions();
    const stepUp = await tq.webauthn.primaryVerify({ attemptId: autofill.attemptId, response: { id: credentialId } });
    expect(stepUp).toMatchObject({ success: false, requiresStepUp: true, externalUsername: USER, riskLevel: 'medium', reasons: [{ code: 'number_match_requested' }] });
    await tq.login.request({ externalUsername: stepUp.externalUsername, type: 'LOGIN', parentCorrelationId: stepUp.correlationId });
    expect((await lastRequest()).parentCorrelationId).toBe(stepUp.correlationId);
    // An attempt is used once.
    await expect(tq.webauthn.primaryVerify({ attemptId: autofill.attemptId, response: { id: credentialId } })).rejects.toMatchObject({ status: 400 });
  });

  test('recovery.start sends the reset page\'s evidence and answers caseCode and riskLevel; it refuses like a sign-in', async () => {
    for (const v of ['v1@acme.com', 'v2@acme.com']) await control('/__test/link', { user: v });
    const started = await tq.recovery.start({ externalUsername: USER, fallbackVouchers: ['v1@acme.com', 'v2@acme.com'], deviceRiskRequestId: '', context: { ticket: 'T-1' } });
    expect(await lastBody('/recovery/start')).toEqual({ externalUsername: USER, fallbackVouchers: ['v1@acme.com', 'v2@acme.com'], deviceRiskRequestId: '', context: { ticket: 'T-1' } });
    expect(started).toMatchObject({ caseCode: 'RCV-2QX', riskLevel: 'low', status: 'AWAITING_DEVICE' });
    await control('/__test/opts', { riskUnavailable: true });
    await expect(tq.recovery.start({ externalUsername: USER })).rejects.toBeInstanceOf(TouchqueRiskUnavailableError);
    await control('/__test/opts', { riskUnavailable: null, actionDeny: true });
    await expect(tq.recovery.start({ externalUsername: USER })).rejects.toMatchObject({ code: 'blocked', data: { reason: 'action' } });
  });
});

describe('the Node fake answers the same contract', () => {
  test('correlation ids link a push; the identification, passkeyCapable and riskLevel are kept; passkey sign-in', async () => {
    const api = await startFakeApi();
    try {
      api.linked.add(USER);
      const risk = await api.client.risk.check({ externalUsername: USER, deviceRiskRequestId: '' });
      expect(api.lastCheck).toEqual({ externalUsername: USER, deviceRiskRequestId: '' });
      const sent = await api.client.login.request({ externalUsername: USER, type: 'LOGIN', deviceRiskRequestId: LONG_ID, parentCorrelationId: risk.correlationId, passkeyCapable: true });
      expect(api.requests.at(-1)).toMatchObject({ deviceRiskRequestId: LONG_ID.slice(0, 64), parentCorrelationId: risk.correlationId, passkeyCapable: true, riskLevel: 'low' });
      expect(sent.riskLevel).toBe('low');
      expect((await api.client.login.status(sent.requestId)).riskLevel).toBe('low');
      await api.client.login.request({ externalUsername: USER, type: 'LOGIN', parentCorrelationId: 'made-up-correlation' });
      expect(api.requests.at(-1)!.parentCorrelationId).toBeNull();

      const credentialId = api.addPasskey(USER);
      api.opts.passkeyStepUp = true;
      const { attemptId } = await api.client.webauthn.primaryOptions({ externalUsername: USER });
      const stepUp = await api.client.webauthn.primaryVerify({ attemptId, response: { id: credentialId }, deviceRiskRequestId: 'dre_y' });
      expect(api.calls.at(-1)!.body).toEqual({ attemptId, response: { id: credentialId }, deviceRiskRequestId: 'dre_y' });
      expect(stepUp).toMatchObject({ requiresStepUp: true, riskLevel: 'medium' });
      await api.client.login.request({ externalUsername: USER, type: 'LOGIN', parentCorrelationId: stepUp.correlationId });
      expect(api.requests.at(-1)!.parentCorrelationId).toBe(stepUp.correlationId);

      api.opts = { riskUnavailable: true };
      await expect(api.client.login.request({ externalUsername: USER, type: 'LOGIN' })).rejects.toBeInstanceOf(TouchqueRiskUnavailableError);
      expect((await api.client.risk.check({ externalUsername: USER })).reasons[0].code).toBe('checks_incomplete');
    } finally {
      await api.close();
    }
  });
});
