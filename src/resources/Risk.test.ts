import { describe, test, expect, vi } from 'vitest';
import { Risk, parseRiskCheck } from './Risk';
import { TouchqueConfigError } from '../errors';
import type { HttpClient } from '../core/HttpClient';

function fakeHttp() {
  return { post: vi.fn(), get: vi.fn(), delete: vi.fn() } as unknown as HttpClient;
}

describe('Risk resource', () => {
  test('check() POSTs the user and omits unset optional fields', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ prompt: true, reasons: [], assurance: 'normal', silentMode: 'enforce' });
    await new Risk(http).check({ externalUsername: 'a@b.com' });
    expect(http.post).toHaveBeenCalledWith('/risk/check', { externalUsername: 'a@b.com' });
  });

  test('check() sends every given field, maxAgeSeconds 0 included', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ prompt: false, reasons: [{ code: 'known_browser', text: 't' }], assurance: 'high', silentMode: 'enforce' });
    const res = await new Risk(http).check({
      externalUsername: 'a@b.com', type: 'LOGIN', clientIp: '203.0.113.7', userAgent: 'UA', browserProof: 'eyJ2IjoxfQ', maxAgeSeconds: 0,
    });
    expect(http.post).toHaveBeenCalledWith('/risk/check', {
      externalUsername: 'a@b.com', type: 'LOGIN', clientIp: '203.0.113.7', userAgent: 'UA', browserProof: 'eyJ2IjoxfQ', maxAgeSeconds: 0,
    });
    expect(res).toEqual({ prompt: false, reasons: [{ code: 'known_browser', text: 't' }], assurance: 'high', silentMode: 'enforce' });
  });

  test('check() sends deviceRiskRequestId whenever it is a string (\'\' included, cut to 64) and returns the check\'s correlationId', async () => {
    const http = fakeHttp();
    (http.post as any).mockResolvedValue({ prompt: true, reasons: [], assurance: 'normal', silentMode: 'enforce', correlationId: '6f1c2a40-0b7e-4c55-9a43-9b1f2d3e4c5d' });
    const risk = new Risk(http);
    const res = await risk.check({ externalUsername: 'a@b.com', deviceRiskRequestId: '' });
    expect(http.post).toHaveBeenLastCalledWith('/risk/check', { externalUsername: 'a@b.com', deviceRiskRequestId: '' });
    expect(res.correlationId).toBe('6f1c2a40-0b7e-4c55-9a43-9b1f2d3e4c5d');
    await risk.check({ externalUsername: 'a@b.com', deviceRiskRequestId: 'd'.repeat(80) });
    expect((http.post as any).mock.calls.at(-1)[1].deviceRiskRequestId).toHaveLength(64);
  });

  test('parseRiskCheck() keeps a correlationId only in the shape Touchque takes back as parentCorrelationId', () => {
    expect(parseRiskCheck({ prompt: true, correlationId: 'sso-1234:ab.c_d' }).correlationId).toBe('sso-1234:ab.c_d');
    for (const bad of ['short', 'has space 12345', 'x'.repeat(129), 42, null]) {
      expect(parseRiskCheck({ prompt: true, correlationId: bad })).not.toHaveProperty('correlationId');
    }
  });

  test('browsers() GETs with the user as a query parameter; forgetBrowsers() sends the thumbprint only when given', async () => {
    const http = fakeHttp();
    (http.get as any).mockResolvedValue({ browsers: [{ thumbprint: 'tp' }] });
    (http.post as any).mockResolvedValue({ forgotten: 2 });
    const risk = new Risk(http);
    expect((await risk.browsers({ externalUsername: 'a@b.com' })).browsers).toEqual([{ thumbprint: 'tp' }]);
    expect(http.get).toHaveBeenCalledWith('/risk/browsers', { externalUsername: 'a@b.com' });
    await risk.forgetBrowsers({ externalUsername: 'a@b.com' });
    expect(http.post).toHaveBeenLastCalledWith('/risk/browsers/forget', { externalUsername: 'a@b.com' });
    expect(await risk.forgetBrowsers({ externalUsername: 'a@b.com', thumbprint: 'tp' })).toEqual({ forgotten: 2 });
    expect(http.post).toHaveBeenLastCalledWith('/risk/browsers/forget', { externalUsername: 'a@b.com', thumbprint: 'tp' });
  });

  test('a missing user is a clear error before any request', async () => {
    const http = fakeHttp();
    const risk = new Risk(http);
    await expect(risk.check({} as never)).rejects.toBeInstanceOf(TouchqueConfigError);
    await expect(risk.browsers({} as never)).rejects.toBeInstanceOf(TouchqueConfigError);
    await expect(risk.forgetBrowsers({} as never)).rejects.toBeInstanceOf(TouchqueConfigError);
    expect(http.post).not.toHaveBeenCalled();
    expect(http.get).not.toHaveBeenCalled();
  });
});
