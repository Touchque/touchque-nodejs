import { describe, test, expect, vi, beforeEach, afterEach } from 'vitest';
import { startFakeApi, FakeApi } from './testing/fakeApi';
import express from 'express';
import request from 'supertest';
import { touchqueRouter } from './router';
import { TouchqueRejectedError, TouchqueTimeoutError } from './errors';
import type { Touchque } from './index';

function fakeTq(overrides: Record<string, any> = {}): Touchque {
  return {
    auth: {
      generateSecret: vi.fn(async () => ({ secret: 'S3CR3T', qrCodeDataUrl: 'data:image/png;base64,x' })),
      resetSecret: vi.fn(async () => ({ secret: 'NEWSECRET', qrCodeDataUrl: 'data:image/png;base64,y' })),
      getUser: vi.fn(async () => ({ used: false, deviceId: null })),
      ...overrides.auth,
    },
    login: {
      verify: vi.fn(async () => ({ approved: true, status: 'CONFIRMED', requestId: 'req_1', challengeCode: '42' })),
      ...overrides.login,
    },
    offline: {
      challenge: vi.fn(async () => ({ challengeId: 'c1', qr: 'TQ1.a.b', qrDataUrl: 'data:image/png;base64,q', expiresAt: 't', expiresInSeconds: 120, totpAvailable: true })),
      verify: vi.fn(async () => ({ approved: true, challengeId: 'c1', externalUsername: 'user@example.com', type: 'LOGIN' })),
      verifyTotp: vi.fn(async () => ({ approved: true, externalUsername: 'user@example.com' })),
      ...overrides.offline,
    },
    webauthn: {
      primaryOptions: vi.fn(async () => ({ attemptId: 'att_1', options: {} })),
      primaryVerify: vi.fn(async () => ({ success: true, externalUsername: 'user@example.com', requestId: 'req_2' })),
      authenticateOptions: vi.fn(async () => ({ someOption: true })),
      authenticateVerify: vi.fn(async () => ({ success: true, message: 'approved' })),
      registerOptions: vi.fn(async () => ({})),
      registerVerify: vi.fn(async () => ({ verified: true, credentialId: 'cred_1' })),
      listCredentials: vi.fn(async () => ({ credentials: [] })),
      deleteCredential: vi.fn(async () => ({ deleted: true })),
      ...overrides.webauthn,
    },
  } as unknown as Touchque;
}

function appWithRouter(tq: Touchque, routerOptions: Partial<Parameters<typeof touchqueRouter>[1]> = {}) {
  const app = express();
  app.use(express.json());
  app.use(
    '/touchque',
    touchqueRouter(tq, { getUserId: () => 'user@example.com', ...routerOptions } as any),
  );
  return app;
}

describe('touchqueRouter — enrollment', () => {
  test('POST /enroll/start 401s when getUserId returns nothing', async () => {
    const app = appWithRouter(fakeTq(), { getUserId: () => undefined });
    const res = await request(app).post('/touchque/enroll/start');
    expect(res.status).toBe(401);
    expect(res.body.error).toBe('UNAUTHORIZED_FOR_2FA');
  });

  test('POST /enroll/start returns the secret + QR', async () => {
    const app = appWithRouter(fakeTq());
    const res = await request(app).post('/touchque/enroll/start');
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ secret: 'S3CR3T', qrCodeDataUrl: expect.any(String) });
  });

  test('POST /enroll/start retries via resetSecret on a 409 (existing unexpired secret)', async () => {
    const tq = fakeTq({
      auth: { generateSecret: vi.fn(async () => { throw { status: 409 }; }) },
    });
    const app = appWithRouter(tq);
    const res = await request(app).post('/touchque/enroll/start');
    expect(res.status).toBe(200);
    expect(res.body.secret).toBe('NEWSECRET');
    expect((tq.auth as any).resetSecret).toHaveBeenCalled();
  });

  test('POST /enroll/start NEVER replaces an already-linked phone (409 already_linked, no reset)', async () => {
    const tq = fakeTq({
      auth: {
        generateSecret: vi.fn(async () => { throw { status: 409 }; }),
        getUser: vi.fn(async () => ({ used: true, deviceId: 'victim-phone' })),
      },
    });
    const app = appWithRouter(tq);
    const res = await request(app).post('/touchque/enroll/start');
    expect(res.status).toBe(409);
    expect(res.body.error).toBe('already_linked');
    expect((tq.auth as any).resetSecret).not.toHaveBeenCalled();
  });

  test('GET /enroll/status maps a 404 to { linked: false } instead of erroring', async () => {
    const tq = fakeTq({ auth: { getUser: vi.fn(async () => { throw { status: 404 }; }) } });
    const app = appWithRouter(tq);
    const res = await request(app).get('/touchque/enroll/status');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ linked: false, used: false, deviceId: null });
  });

  test('GET /enroll/status reports linked once the device is set', async () => {
    const tq = fakeTq({ auth: { getUser: vi.fn(async () => ({ used: true, deviceId: 'dev_1' })) } });
    const app = appWithRouter(tq);
    const res = await request(app).get('/touchque/enroll/status');
    expect(res.body).toEqual({ linked: true, used: true, deviceId: 'dev_1' });
  });
});

describe('touchqueRouter — classic login (two-phase)', () => {
  let api: FakeApi;
  beforeEach(async () => { api = await startFakeApi(); api.linked.add('user@example.com'); });
  afterEach(async () => { await api.close(); });
  const realApp = (opts: Record<string, unknown> = {}) => appWithRouter(api.client, { rateLimit: false, ...opts });

  test('pre-auth POST /login never hands an unlinked user a linking QR or recovery codes', async () => {
    const res = await request(realApp()).post('/touchque/login').send({ externalUsername: 'new@example.com' });
    expect(res.status).toBe(202);
    expect(res.body.touchque).toEqual({ state: 'enroll', reason: 'enrollment_off' });
    expect(api.calls.some((c) => c.path === '/auth/generate-secret')).toBe(false);
  });

  test('POST /login behind the password step (getLoginUser) still offers first-time linking', async () => {
    const res = await request(realApp({ getLoginUser: () => 'new@example.com' })).post('/touchque/login').send({});
    expect(res.status).toBe(202);
    expect(res.body.touchque.state).toBe('enroll');
    expect(res.body.touchque.enroll.qrCodeDataUrl).toBeTruthy();
  });

  // R1-03: the browser polls every 1.5 s; with the default limiter the 6th
  // poll used to be a 429 while the push was still on the phone.
  test('polling a sent push is not counted against the default per-user limit', async () => {
    const app = appWithRouter(api.client);
    const first = await request(app).post('/touchque/login').send({ externalUsername: 'user@example.com' });
    expect(first.status).toBe(202);
    for (let i = 0; i < 12; i++) {
      if (i === 9) api.approve();
      const poll = await request(app).post('/touchque/login').set('X-Touchque-Token', first.body.token).send({ externalUsername: 'user@example.com' });
      if (i < 9) expect(poll.status).toBe(202);
      else { expect(poll.status).toBe(200); break; }
    }
    // New attempts still are: 4 more starts fill the per-user budget of 5.
    for (let i = 0; i < 4; i++) await request(app).post('/touchque/login').send({ externalUsername: 'user@example.com' });
    expect((await request(app).post('/touchque/login').send({ externalUsername: 'user@example.com' })).status).toBe(429);
  });

  test('polls that only keep the first-time QR are never charged to the user', async () => {
    const app = appWithRouter(api.client, { getLoginUser: () => 'new@example.com', rateLimit: { perUser: 2, perIp: 100 } });
    const first = await request(app).post('/touchque/login').send({});
    expect(first.body.touchque.enroll.qrCodeDataUrl).toBeTruthy();
    let token = first.body.token;
    for (let i = 0; i < 12; i++) {
      const poll = await request(app).post('/touchque/login').set('X-Touchque-Token', token).send({});
      expect(poll.status).toBe(202);
      expect(poll.body.touchque).toEqual({ state: 'enroll', expiresAt: first.body.touchque.enroll.expiresAt });
      token = poll.body.token;
    }
    api.linked.add('new@example.com');
    const linked = await request(app).post('/touchque/login').set('X-Touchque-Token', token).send({});
    expect(linked.body.touchque.state).toBe('waiting'); // the push after linking is the user's 2nd charge
    expect(api.calls.filter((c) => c.path === '/auth/generate-secret' || c.path === '/auth/secret/reset')).toHaveLength(1);
  });

  test('replaying the first-time QR token after linking is charged: 429 once the per-user budget is spent', async () => {
    const app = appWithRouter(api.client, { getLoginUser: () => 'new@example.com', rateLimit: { perUser: 3, perIp: 100 } });
    const first = await request(app).post('/touchque/login').send({});
    api.linked.add('new@example.com');
    const replays = [];
    for (let i = 0; i < 4; i++) replays.push(await request(app).post('/touchque/login').set('X-Touchque-Token', first.body.token).send({}));
    expect(replays.map((r) => r.status)).toEqual([202, 202, 429, 429]);
    expect(replays[2].body).toMatchObject({ error: 'RATE_LIMITED', retryAfter: expect.any(Number) });
    expect(replays[2].headers['retry-after']).toBeTruthy();
    expect(api.calls.filter((c) => c.path === '/login/request')).toHaveLength(3); // the first attempt and 2 pushes
  });

  test('a poll on a QR already within 15 s of its expiry is charged up front, as a fresh attempt', async () => {
    api.opts.secretTtlMs = 10_000;
    const app = appWithRouter(api.client, { getLoginUser: () => 'new@example.com', rateLimit: { perUser: 2, perIp: 100 } });
    let token = (await request(app).post('/touchque/login').send({})).body.token;
    const statuses: number[] = [];
    for (let i = 0; i < 3; i++) {
      const poll = await request(app).post('/touchque/login').set('X-Touchque-Token', token).send({});
      statuses.push(poll.status);
      token = poll.body.token ?? token;
    }
    expect(statuses).toEqual([202, 429, 429]);
  });

  test('a status poll whose QR reaches its renewal inside runGuard is charged to the user (beforeStart)', async () => {
    api.opts.secretTtlMs = 15_400; // the 15 s margin begins 400 ms after the QR
    const t0 = Date.now();
    const clock = vi.spyOn(Date, 'now').mockReturnValue(t0);
    const getUser = api.client.auth.getUser.bind(api.client.auth);
    // Reading the link state takes the clock past the margin: counted as a status poll, renewed in runGuard.
    const slow = vi.spyOn(api.client.auth, 'getUser').mockImplementation(async (o) => { clock.mockReturnValue(t0 + 1_000); return getUser(o); });
    try {
      const app = appWithRouter(api.client, { getLoginUser: () => 'new@example.com', rateLimit: { perUser: 3, perIp: 100 } });
      const first = await request(app).post('/touchque/login').send({});
      const statuses: number[] = [];
      for (let i = 0; i < 3; i++) {
        clock.mockReturnValue(t0);
        statuses.push((await request(app).post('/touchque/login').set('X-Touchque-Token', first.body.token).send({})).status);
      }
      expect(statuses).toEqual([202, 202, 429]); // perUser 3: the first attempt and 2 renewals
      expect(api.calls.filter((c) => c.path === '/auth/secret/reset')).toHaveLength(2);
    } finally {
      slow.mockRestore();
      clock.mockRestore();
    }
  });

  test('a refusal names its state (and reason) in X-Touchque-State / X-Touchque-Reason', async () => {
    const app = realApp();
    const first = await request(app).post('/touchque/login').send({ externalUsername: 'user@example.com' });
    expect(first.headers['x-touchque-state']).toBeUndefined();
    api.reject();
    const rejected = await request(app).post('/touchque/login').set('X-Touchque-Token', first.body.token).send({ externalUsername: 'user@example.com' });
    expect(rejected.status).toBe(403);
    expect(rejected.headers['x-touchque-state']).toBe('rejected');
    expect(rejected.headers['x-touchque-reason']).toBeUndefined();
    api.opts.blocked = 'geo_policy';
    const blocked = await request(app).post('/touchque/login').send({ externalUsername: 'user@example.com' });
    expect(blocked.headers['x-touchque-state']).toBe('blocked');
    expect(blocked.headers['x-touchque-reason']).toBe('geo_policy');
  });

  test('a forged or foreign token is a new attempt and is counted', async () => {
    const app = appWithRouter(api.client);
    for (let i = 0; i < 5; i++) await request(app).post('/touchque/login').set('X-Touchque-Token', 'forged').send({ externalUsername: 'user@example.com' });
    expect((await request(app).post('/touchque/login').set('X-Touchque-Token', 'forged').send({ externalUsername: 'user@example.com' })).status).toBe(429);
  });

  test('POST /login 400s without externalUsername', async () => {
    const res = await request(realApp()).post('/touchque/login').send({});
    expect(res.status).toBe(400);
  });

  test('first POST /login answers 202 with the matching number BEFORE approval; the token completes it once', async () => {
    api.opts.numberMatch = true;
    const onAuthenticated = vi.fn();
    const app = realApp({ onAuthenticated, getDetails: () => ({ Action: 'Sign in' }) });
    const first = await request(app).post('/touchque/login').set('User-Agent', 'Mozilla/5.0 (Macintosh)').send({ externalUsername: 'user@example.com' });
    expect(first.status).toBe(202);
    expect(first.body.touchque).toMatchObject({ state: 'waiting', number: '47', details: [{ label: 'Action', value: 'Sign in' }] });
    const sent = api.calls.find((c) => c.path === '/login/request')!.body;
    expect(sent).toMatchObject({ externalUsername: 'user@example.com', type: 'LOGIN', userAgent: 'Mozilla/5.0 (Macintosh)' });
    expect(onAuthenticated).not.toHaveBeenCalled();

    api.approve();
    const done = await request(app).post('/touchque/login').set('X-Touchque-Token', first.body.token).send({ externalUsername: 'user@example.com' });
    expect(done.status).toBe(200);
    expect(done.body).toMatchObject({ status: 'success', requestId: first.body.touchque.requestId, assurance: { method: 'push' } });
    expect(onAuthenticated).toHaveBeenCalledTimes(1);
    expect(onAuthenticated.mock.calls[0][2]).toMatchObject({ externalUsername: 'user@example.com', via: 'login' });

    const replay = await request(app).post('/touchque/login').set('X-Touchque-Token', first.body.token).send({ externalUsername: 'user@example.com' });
    expect(replay.status).not.toBe(200);
    expect(onAuthenticated).toHaveBeenCalledTimes(1);
  });

  test('rejected → 403 rejected; unknown user → 202 enroll (first-time QR)', async () => {
    const app = realApp();
    const first = await request(app).post('/touchque/login').send({ externalUsername: 'user@example.com' });
    api.reject();
    const rej = await request(app).post('/touchque/login').set('X-Touchque-Token', first.body.token).send({ externalUsername: 'user@example.com' });
    expect(rej.status).toBe(403);
    expect(rej.body.touchque.state).toBe('rejected');
    const fresh = await request(app).post('/touchque/login').send({ externalUsername: 'new@example.com' });
    expect(fresh.status).toBe(202);
    expect(fresh.body.touchque.state).toBe('enroll');
  });

  test('Touchque unreachable → 503 without internal details', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const app = realApp();
    await api.close();
    const res = await request(app).post('/touchque/login').send({ externalUsername: 'user@example.com' });
    expect(res.status).toBe(503);
    expect(res.body.error.code).toBe('unavailable');
    spy.mockRestore();
    api = await startFakeApi(); // afterEach closes it
  });
});

describe('touchqueRouter — passkeys', () => {
  test('POST /passkey/authenticate/options relays to webauthn.primaryOptions', async () => {
    const app = appWithRouter(fakeTq());
    const res = await request(app).post('/touchque/passkey/authenticate/options').send({ email: 'user@example.com' });
    expect(res.status).toBe(200);
    expect(res.body.attemptId).toBe('att_1');
  });

  test('POST /passkey/authenticate/options with no email asks for options for any passkey (autofill)', async () => {
    const tq = fakeTq();
    const app = appWithRouter(tq);
    const res = await request(app).post('/touchque/passkey/authenticate/options').send({});
    expect(res.status).toBe(200);
    expect(tq.webauthn.primaryOptions).toHaveBeenCalledWith({});
  });

  test('POST /passkey/authenticate/verify calls onAuthenticated on success', async () => {
    const onAuthenticated = vi.fn();
    const app = appWithRouter(fakeTq(), { onAuthenticated });
    const res = await request(app).post('/touchque/passkey/authenticate/verify').send({ attemptId: 'att_1', response: {} });
    expect(res.status).toBe(200);
    expect(onAuthenticated).toHaveBeenCalledWith(
      expect.anything(),
      expect.anything(),
      { externalUsername: 'user@example.com', requestId: 'req_2', via: 'passkey' },
    );
  });

  test('POST /passkey/authenticate/verify surfaces requiresStepUp without calling onAuthenticated', async () => {
    const onAuthenticated = vi.fn();
    const tq = fakeTq({ webauthn: { primaryVerify: vi.fn(async () => ({ success: false, requiresStepUp: true })) } });
    const app = appWithRouter(tq, { onAuthenticated });
    const res = await request(app).post('/touchque/passkey/authenticate/verify').send({});
    expect(res.body).toEqual({ requiresStepUp: true });
    expect(onAuthenticated).not.toHaveBeenCalled();
  });

  test('POST /passkey/login/options relays to webauthn.authenticateOptions (approve a pending request)', async () => {
    const tq = fakeTq();
    const app = appWithRouter(tq);
    const res = await request(app).post('/touchque/passkey/login/options').send({ requestId: 'req_9' });
    expect(res.status).toBe(200);
    expect((tq.webauthn as any).authenticateOptions).toHaveBeenCalledWith({ requestId: 'req_9' });
  });

  test('POST /passkey/login/verify opens the session for the user Touchque approved, ignoring a name from the browser', async () => {
    const onAuthenticated = vi.fn();
    const tq = fakeTq();
    (tq.webauthn as any).authenticateVerify = vi.fn(async () => ({ success: true, message: 'approved', externalUsername: 'attacker@example.com', requestId: 'req_9' }));
    const app = appWithRouter(tq, { onAuthenticated });
    const res = await request(app)
      .post('/touchque/passkey/login/verify')
      .send({ requestId: 'req_9', response: {}, externalUsername: 'victim@example.com' });
    expect(res.status).toBe(200);
    expect(onAuthenticated).toHaveBeenCalledTimes(1);
    expect(onAuthenticated).toHaveBeenCalledWith(
      expect.anything(),
      expect.anything(),
      { externalUsername: 'attacker@example.com', requestId: 'req_9', via: 'passkey' },
    );
  });

  test('POST /passkey/login/verify never opens a session when Touchque does not name the user (older API)', async () => {
    const onAuthenticated = vi.fn();
    const app = appWithRouter(fakeTq(), { onAuthenticated });
    await request(app).post('/touchque/passkey/login/verify').send({ requestId: 'req_9', response: {}, externalUsername: 'victim@example.com' });
    expect(onAuthenticated).not.toHaveBeenCalled();
  });

  test('the auth-required passkey routes 401 without a resolvable user', async () => {
    const app = appWithRouter(fakeTq(), { getUserId: () => undefined });
    const optionsRes = await request(app).post('/touchque/passkey/register/options');
    const listRes = await request(app).get('/touchque/passkey/credentials');
    const delRes = await request(app).delete('/touchque/passkey/credentials/abc');
    expect(optionsRes.status).toBe(401);
    expect(listRes.status).toBe(401);
    expect(delRes.status).toBe(401);
  });

  test('DELETE /passkey/credentials/:id relays to webauthn.deleteCredential', async () => {
    const tq = fakeTq();
    const app = appWithRouter(tq);
    const res = await request(app).delete('/touchque/passkey/credentials/cred_1');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ deleted: true });
    expect((tq.webauthn as any).deleteCredential).toHaveBeenCalledWith('cred_1', { externalUsername: expect.any(String) });
  });
});

describe('touchqueRouter — offline sign', () => {
  // These cases exercise the routes themselves; the default (no first factor
  // => offline routes off) is covered right below.
  const UNBOUND = { allowOfflineWithoutFirstFactor: true };

  test('A8: without getLoginUser the offline routes are off by default (403, Touchque never called)', async () => {
    const tq = fakeTq();
    const app = appWithRouter(tq, { rateLimit: false });
    for (const [path, body] of [['/touchque/offline/challenge', { externalUsername: 'victim@example.com' }], ['/touchque/offline/verify', { challengeId: 'c1', code: 'AAAAAAA' }], ['/touchque/offline/totp', { externalUsername: 'victim@example.com', code: 'AAAAAAA' }]] as const) {
      const res = await request(app).post(path).send(body);
      expect(res.status).toBe(403);
      expect(res.body.error).toBe('OFFLINE_REQUIRES_FIRST_FACTOR');
    }
    expect((tq.offline as any).challenge).not.toHaveBeenCalled();
    expect((tq.offline as any).verify).not.toHaveBeenCalled();
    expect((tq.offline as any).verifyTotp).not.toHaveBeenCalled();
  });

  test('POST /offline/challenge issues a QR for the typed user with the caller\'s IP/UA and getDetails()', async () => {
    const tq = fakeTq();
    const app = appWithRouter(tq, { ...UNBOUND, getDetails: () => ({ Action: 'Sign in' }) });
    const res = await request(app).post('/touchque/offline/challenge').set('User-Agent', 'Mozilla/5.0 (Macintosh)').send({ externalUsername: 'User@Example.com' });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ challengeId: 'c1', qr: 'TQ1.a.b', totpAvailable: true });
    expect((tq.offline.challenge as any)).toHaveBeenCalledWith(expect.objectContaining({
      externalUsername: 'user@example.com', type: 'LOGIN', userAgent: 'Mozilla/5.0 (Macintosh)', details: { Action: 'Sign in' }, clientIp: expect.any(String),
    }));
  });

  test('POST /offline/challenge 400s without externalUsername', async () => {
    const res = await request(appWithRouter(fakeTq(), UNBOUND)).post('/touchque/offline/challenge').send({});
    expect(res.status).toBe(400);
  });

  test('POST /offline/verify calls onAuthenticated with the username TOUCHQUE returned, not the one in the body', async () => {
    const onAuthenticated = vi.fn();
    const app = appWithRouter(fakeTq(), { ...UNBOUND, onAuthenticated });
    const res = await request(app).post('/touchque/offline/verify').send({ challengeId: 'c1', code: 'ABC-DEFG', externalUsername: 'victim@example.com' });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ status: 'success', approved: true, requestId: 'c1' });
    expect(onAuthenticated).toHaveBeenCalledWith(expect.anything(), expect.anything(), { externalUsername: 'user@example.com', requestId: 'c1', via: 'offline' });
  });

  test('POST /offline/verify: a wrong code is 401 and does NOT authenticate', async () => {
    const onAuthenticated = vi.fn();
    const tq = fakeTq({ offline: { verify: vi.fn(async () => ({ approved: false, reason: 'invalid_code', attemptsLeft: 4 })) } });
    const res = await request(appWithRouter(tq, { ...UNBOUND, onAuthenticated })).post('/touchque/offline/verify').send({ challengeId: 'c1', code: 'AAAAAAA' });
    expect(res.status).toBe(401);
    expect(res.body).toMatchObject({ approved: false, reason: 'invalid_code', attemptsLeft: 4 });
    expect(onAuthenticated).not.toHaveBeenCalled();
  });

  test('POST /offline/verify: expired / used / locked are 400 and do NOT authenticate', async () => {
    const onAuthenticated = vi.fn();
    const tq = fakeTq({ offline: { verify: vi.fn(async () => ({ approved: false, reason: 'expired' })) } });
    const res = await request(appWithRouter(tq, { ...UNBOUND, onAuthenticated })).post('/touchque/offline/verify').send({ challengeId: 'c1', code: 'AAAAAAA' });
    expect(res.status).toBe(400);
    expect(onAuthenticated).not.toHaveBeenCalled();
  });

  test('POST /offline/totp verifies with the action type (so critical actions are refused) and authenticates', async () => {
    const onAuthenticated = vi.fn();
    const tq = fakeTq();
    const res = await request(appWithRouter(tq, { ...UNBOUND, onAuthenticated, actionType: 'LOGIN' })).post('/touchque/offline/totp').send({ externalUsername: 'User@Example.com', code: 'ABCDEFG' });
    expect(res.status).toBe(200);
    expect((tq.offline.verifyTotp as any)).toHaveBeenCalledWith(expect.objectContaining({ externalUsername: 'user@example.com', code: 'ABCDEFG', type: 'LOGIN' }));
    expect(onAuthenticated).toHaveBeenCalledWith(expect.anything(), expect.anything(), { externalUsername: 'user@example.com', via: 'offline-totp' });
  });
});

/** Same client IP on every request (loopback can arrive as IPv4 or IPv6, which splits per-IP counters). */
function fixedIpApp(tq: Touchque, routerOptions: Record<string, unknown>) {
  const app = express();
  app.set('trust proxy', true);
  app.use(express.json());
  app.use('/touchque', touchqueRouter(tq, { getUserId: () => 'u', ...routerOptions } as any));
  return app;
}

describe('touchqueRouter — abuse protection (pre-auth routes)', () => {
  test('with getLoginUser, POST /login pushes ONLY to the first-factor user, never to a username from the body', async () => {
    const api = await startFakeApi();
    api.linked.add('alice@example.com');
    const app = appWithRouter(api.client, { getLoginUser: () => 'Alice@Example.com', rateLimit: false });
    const res = await request(app).post('/touchque/login').send({ externalUsername: 'victim@example.com' });
    expect(res.status).toBe(202);
    const pushes = api.calls.filter((c) => c.path === '/login/request').map((c) => c.body.externalUsername);
    expect(pushes).toEqual(['alice@example.com']);
    await api.close();
  });

  test('with getLoginUser, pre-auth routes 401 when nobody passed the first factor (no push is sent)', async () => {
    const tq = fakeTq();
    const app = appWithRouter(tq, { getLoginUser: () => undefined, rateLimit: false });
    for (const [path, body] of [['/touchque/login', { externalUsername: 'victim@example.com' }], ['/touchque/offline/challenge', { externalUsername: 'victim@example.com' }], ['/touchque/offline/totp', { externalUsername: 'victim@example.com', code: 'AAAAAAA' }]] as const) {
      const res = await request(app).post(path).send(body);
      expect(res.status).toBe(401);
      expect(res.body.error).toBe('FIRST_FACTOR_REQUIRED');
    }
    expect((tq.login as any).verify).not.toHaveBeenCalled();
    expect((tq.offline as any).challenge).not.toHaveBeenCalled();
  });

  test('with getLoginUser, an offline code for a different user does not open a session', async () => {
    const onAuthenticated = vi.fn();
    const tq = fakeTq({ offline: { verify: vi.fn(async () => ({ approved: true, challengeId: 'c1', externalUsername: 'someone.else@example.com', type: 'LOGIN' })) } });
    const app = appWithRouter(tq, { getLoginUser: () => 'alice@example.com', onAuthenticated, rateLimit: false });
    const res = await request(app).post('/touchque/offline/verify').send({ challengeId: 'c1', code: 'AAAAAAA' });
    expect(res.status).toBe(401);
    expect(onAuthenticated).not.toHaveBeenCalled();
  });

  test('push-bombing one user through /login is capped per username (429 + Retry-After), across IPs', async () => {
    const api = await startFakeApi();
    api.linked.add('victim@example.com');
    const tq = api.client;
    const app = express();
    app.set('trust proxy', true); // lets the test vary req.ip
    app.use(express.json());
    app.use('/touchque', touchqueRouter(tq, { getUserId: () => 'u', rateLimit: { perUser: 3, perIp: 100 } } as any));
    const statuses: number[] = [];
    for (let i = 0; i < 5; i++) {
      const r = await request(app).post('/touchque/login').set('X-Forwarded-For', `198.51.100.${i}`).send({ externalUsername: 'victim@example.com' });
      statuses.push(r.status);
      if (r.status === 429) expect(Number(r.headers['retry-after'])).toBeGreaterThan(0);
    }
    expect(statuses).toEqual([202, 202, 202, 429, 429]);
    // the 30 s de-duplication folds repeats into one pending request; the limiter stopped the rest
    expect(api.calls.filter((c) => c.path === '/login/request')).toHaveLength(3);
    await api.close();
  });

  test('one IP spraying many usernames is capped per IP', async () => {
    const tq = fakeTq();
    const app = fixedIpApp(tq, { allowOfflineWithoutFirstFactor: true, rateLimit: { perIp: 4, perUser: 100 } });
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) statuses.push((await request(app).post('/touchque/offline/challenge').set('X-Forwarded-For', '203.0.113.7').send({ externalUsername: `u${i}@example.com` })).status);
    expect(statuses.filter((s) => s === 429)).toHaveLength(2);
    expect((tq.offline as any).challenge).toHaveBeenCalledTimes(4);
  });

  test('offline code guessing is capped per IP', async () => {
    const tq = fakeTq({ offline: { verify: vi.fn(async () => ({ approved: false, reason: 'invalid_code', attemptsLeft: 3 })) } });
    const app = fixedIpApp(tq, { allowOfflineWithoutFirstFactor: true, rateLimit: { perIp: 3 } });
    const statuses: number[] = [];
    for (let i = 0; i < 5; i++) statuses.push((await request(app).post('/touchque/offline/verify').set('X-Forwarded-For', '203.0.113.7').send({ challengeId: 'c1', code: 'AAAAAAA' })).status);
    expect(statuses).toEqual([401, 401, 401, 429, 429]);
  });

  test('rateLimit: false turns the built-in limiter off', async () => {
    const api = await startFakeApi();
    api.linked.add('a@example.com');
    const app = appWithRouter(api.client, { rateLimit: false });
    for (let i = 0; i < 30; i++) expect((await request(app).post('/touchque/login').send({ externalUsername: 'a@example.com' })).status).toBe(202);
    await api.close();
  });
});

describe('touchqueRouter — phishing-resistant policy', () => {
  test('POST /login answers 202 passkey_required with the requestId when Touchque demands a passkey (no push)', async () => {
    const api = await startFakeApi();
    api.linked.add('a@example.com');
    api.opts.passkeyOnly = true;
    const app = appWithRouter(api.client, { rateLimit: false });
    const res = await request(app).post('/touchque/login').send({ externalUsername: 'a@example.com' });
    expect(res.status).toBe(202);
    expect(res.body.touchque.state).toBe('passkey_required');
    expect(res.body.touchque.requestId).toBe(api.requests[0].id);
    await api.close();
  });

  test('with getLoginUser, a passkey approval for another user opens no session', async () => {
    const onAuthenticated = vi.fn();
    const tq = fakeTq();
    (tq.webauthn as any).authenticateVerify = vi.fn(async () => ({ success: true, message: 'ok', externalUsername: 'other@example.com', requestId: 'r' }));
    const app = appWithRouter(tq, { getLoginUser: () => 'alice@example.com', onAuthenticated, rateLimit: false });
    const res = await request(app).post('/touchque/passkey/login/verify').send({ requestId: 'r', response: {} });
    expect(res.status).toBe(401);
    expect(onAuthenticated).not.toHaveBeenCalled();
  });
});

// R2-12: a passkey approves requests on its own, so a stolen session of the
// partner app must not be able to add one for a user with a linked phone.
describe('touchqueRouter — adding a passkey', () => {
  let api: FakeApi;
  beforeEach(async () => { api = await startFakeApi(); });
  afterEach(async () => { await api.close(); });

  test('a user with no linked phone gets the options at once', async () => {
    const res = await request(appWithRouter(api.client)).post('/touchque/passkey/register/options').send({});
    expect(res.status).toBe(200);
    expect(res.body.challenge).toBe('reg-challenge');
  });

  test('a user with a linked phone approves on the phone first (number matched), then gets the options once', async () => {
    api.linked.add('user@example.com');
    const app = appWithRouter(api.client);
    const first = await request(app).post('/touchque/passkey/register/options').send({});
    expect(first.status).toBe(202);
    expect(first.body.touchque).toMatchObject({ state: 'waiting', number: '47' });
    expect(api.calls.find((c) => c.path === '/login/request')?.body.type).toBe('PASSKEY_ENROLL');

    const waiting = await request(app).post('/touchque/passkey/register/options').set('X-Touchque-Token', first.body.token).send({});
    expect(waiting.status).toBe(202);
    api.approve();
    const done = await request(app).post('/touchque/passkey/register/options').set('X-Touchque-Token', first.body.token).send({});
    expect(done.status).toBe(200);
    expect(done.body.challenge).toBe('reg-challenge');
    const again = await request(app).post('/touchque/passkey/register/options').set('X-Touchque-Token', first.body.token).send({});
    expect(again.status).not.toBe(200);
  });

  test('a token for a user with no phone: enrollment_off, never a linking QR', async () => {
    const res = await request(appWithRouter(api.client)).post('/touchque/passkey/register/options').set('X-Touchque-Token', 'stale').send({});
    expect(res.status).toBe(202);
    expect(res.body.touchque).toEqual({ state: 'enroll', reason: 'enrollment_off' });
    expect(api.calls.some((c) => c.path === '/auth/generate-secret' || c.path === '/auth/secret/reset')).toBe(false);
  });

  test('a rejected approval gives no options', async () => {
    api.linked.add('user@example.com');
    const app = appWithRouter(api.client);
    const first = await request(app).post('/touchque/passkey/register/options').send({});
    api.reject();
    const res = await request(app).post('/touchque/passkey/register/options').set('X-Touchque-Token', first.body.token).send({});
    expect(res.status).toBe(403);
    expect(api.calls.filter((c) => c.path === '/webauthn/register/options' && c.body.approvalRequestId)).toHaveLength(0);
  });
});

// Risk-fit: the page's Device risk identification, the silent-check link and passkey capability.
describe('touchqueRouter — Device risk identification and passkeyCapable', () => {
  let api: FakeApi;
  beforeEach(async () => { api = await startFakeApi(); api.linked.add('user@example.com'); });
  afterEach(async () => { await api.close(); });
  const pushes = () => api.calls.filter((c) => c.path === '/login/request');

  test('POST /login: the body field wins over the header, passkeyCapable is true, polls send nothing', async () => {
    const app = appWithRouter(api.client, { rateLimit: false });
    const first = await request(app).post('/touchque/login').set('X-Touchque-Device', 'dre_header').send({ externalUsername: 'user@example.com', touchque_request_id: 'dre_body' });
    expect(pushes()[0].body).toMatchObject({ deviceRiskRequestId: 'dre_body', passkeyCapable: true });
    await request(app).post('/touchque/login').set('X-Touchque-Token', first.body.token).send({ externalUsername: 'user@example.com' });
    expect(pushes()).toHaveLength(1);
    await request(app).post('/touchque/login').set('X-Touchque-Device', 'dre_header').send({ externalUsername: 'user@example.com' });
    expect(pushes()[1].body.deviceRiskRequestId).toBe('dre_header');
  });

  test("deviceRiskRequired sends ''; deviceRisk: false sends nothing", async () => {
    await request(appWithRouter(api.client, { rateLimit: false, deviceRiskRequired: true })).post('/touchque/login').send({ externalUsername: 'user@example.com' });
    await request(appWithRouter(api.client, { rateLimit: false, deviceRisk: false })).post('/touchque/login').set('X-Touchque-Device', 'dre_header').send({ externalUsername: 'user@example.com' });
    expect(pushes()[0].body.deviceRiskRequestId).toBe('');
    expect(pushes()[1].body).not.toHaveProperty('deviceRiskRequestId');
  });

  test('silent sign-ins: the check carries it and the push names the check as its parent', async () => {
    const app = appWithRouter(api.client, { rateLimit: false, silentSignIn: true });
    await request(app).post('/touchque/login').set('X-Touchque-Browser', 'proof-1').send({ externalUsername: 'user@example.com', touchque_request_id: 'dre_body' });
    expect(api.calls.find((c) => c.path === '/risk/check')!.body.deviceRiskRequestId).toBe('dre_body');
    const [correlationId] = [...api.parked.keys()];
    expect(pushes()[0].body).toMatchObject({ deviceRiskRequestId: 'dre_body', parentCorrelationId: correlationId });
  });

  test('passkey sign-in forwards it with the address and browser', async () => {
    const credential = api.addPasskey('user@example.com');
    const app = appWithRouter(api.client, { rateLimit: false });
    const { body } = await request(app).post('/touchque/passkey/authenticate/options').send({});
    const res = await request(app).post('/touchque/passkey/authenticate/verify').set('User-Agent', 'UA/1').set('X-Touchque-Device', 'dre_header')
      .send({ attemptId: body.attemptId, response: { id: credential } });
    expect(res.status).toBe(200);
    expect(api.calls.find((c) => c.path === '/webauthn/authenticate/primary/verify')!.body).toMatchObject({ deviceRiskRequestId: 'dre_header', userAgent: 'UA/1' });
  });
});

describe('touchqueRouter — 2FA setup context: POST /enroll/start names the browser as POST /login does', () => {
  const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15';
  const browserOf = (body: Record<string, unknown>) => ({ clientIp: body.clientIp, userAgent: body.userAgent });

  test('the QR, and the new one for an unscanned QR, carry req.ip and the User-Agent', async () => {
    const tq = fakeTq({ auth: { generateSecret: vi.fn(async () => { throw { status: 409 }; }) } });
    const res = await request(fixedIpApp(tq, {})).post('/touchque/enroll/start').set('X-Forwarded-For', '203.0.113.7').set('User-Agent', UA);
    expect(res.status).toBe(200);
    const sent = { externalUsername: 'u', clientIp: '203.0.113.7', userAgent: UA };
    expect(tq.auth.generateSecret).toHaveBeenCalledWith(sent);
    expect(tq.auth.resetSecret).toHaveBeenCalledWith(sent);
  });

  test('a linked phone is still never replaced: only the generate call, with the browser', async () => {
    const tq = fakeTq({
      auth: { generateSecret: vi.fn(async () => { throw { status: 409 }; }), getUser: vi.fn(async () => ({ used: true, deviceId: 'phone' })) },
    });
    const res = await request(fixedIpApp(tq, {})).post('/touchque/enroll/start').set('X-Forwarded-For', '203.0.113.7').set('User-Agent', UA);
    expect(res.status).toBe(409);
    expect(tq.auth.generateSecret).toHaveBeenCalledWith({ externalUsername: 'u', clientIp: '203.0.113.7', userAgent: UA });
    expect(tq.auth.resetSecret).not.toHaveBeenCalled();
  });

  test('the same address and User-Agent as POST /login under every `trust proxy` setting', async () => {
    const api = await startFakeApi();
    try {
      api.linked.add('user@example.com');
      const headers = { 'X-Forwarded-For': '1.2.3.4, 203.0.113.9', 'User-Agent': UA };
      // No trust: the socket's address. One hop or a trusted subnet: the address the proxy saw, never the leftmost hop.
      for (const [trust, expected] of [[false, /127\.0\.0\.1$/], [1, '203.0.113.9'], ['loopback', '203.0.113.9'], [2, '1.2.3.4']] as const) {
        api.calls.length = 0;
        api.pendingSecrets.clear();
        const app = express();
        if (trust !== false) app.set('trust proxy', trust);
        app.use(express.json());
        app.use('/touchque', touchqueRouter(api.client, { getUserId: () => 'new@example.com', getLoginUser: () => 'user@example.com', rateLimit: false }));
        expect((await request(app).post('/touchque/login').set(headers).send({})).status).toBe(202);
        expect((await request(app).post('/touchque/enroll/start').set(headers)).status).toBe(200);
        expect((await request(app).post('/touchque/enroll/start').set(headers)).status).toBe(200); // not scanned yet: a reset
        const login = api.calls.find((c) => c.path === '/login/request')!.body;
        const secrets = api.calls.filter((c) => c.path === '/auth/generate-secret' || c.path === '/auth/secret/reset');
        expect(secrets.map((c) => c.path)).toEqual(['/auth/generate-secret', '/auth/generate-secret', '/auth/secret/reset']);
        for (const c of secrets) expect(browserOf(c.body)).toEqual(browserOf(login));
        expect(login.userAgent).toBe(UA);
        if (typeof expected === 'string') expect(login.clientIp).toBe(expected);
        else expect(login.clientIp).toMatch(expected);
      }
    } finally {
      await api.close();
    }
  });
});
