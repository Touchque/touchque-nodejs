// src/next.ts
// Next.js (App Router) and any Fetch-API framework (Hono, Remix, SvelteKit,
// Bun, Deno, Cloudflare Workers with nodejs_compat):
//
//   export const POST = withTouchque('SEND_MONEY', async (req, { touchque }) => {
//     return Response.json({ ok: true });
//   }, { user: async () => (await auth())?.user?.email });
//
// Same contract as requireTouchque: 202 { touchque: step, token } until the
// user approves, then your handler runs once.

import { Touchque, getDefaultClient } from './index';
import type { LoginRequestDetails } from './types';
import type { Approval } from './steps';
import {
  runGuard, guardInputFromHeaders, silentInputFromHeaders, SilentSignInOptions, GuardRefusal, GuardResult,
  adapterClient, withoutClient, respond, deviceRiskInput, DeviceRiskSource, GUARD_HEADERS,
} from './guard';
import { logOf } from './internal';

type MaybePromise<T> = T | Promise<T>;

export interface WithTouchqueOptions {
  /**
   * Client to use (default: one built from TQ_API_KEY / TQ_API_SECRET on the
   * first request). Without those, the route answers 500 `misconfigured` (401
   * when no one is signed in) and the handler never runs; nothing throws.
   */
  client?: Touchque;
  /** Who is approving — read it from YOUR session (required). */
  user: (req: Request) => MaybePromise<string | undefined | null>;
  /** What the phone shows and the approval is bound to. Build it from server-side state. */
  details?: (req: Request) => MaybePromise<LoginRequestDetails | undefined>;
  referenceId?: (req: Request) => MaybePromise<string | undefined>;
  /** For your Touchque Actions only (`event.context`): roles, plan, amount… Never shown on the phone. */
  context?: (req: Request) => MaybePromise<Record<string, unknown> | undefined>;
  /**
   * End user's IP. Default: none, unless `trustedProxyHops` is set. Use a
   * preset such as `ipFromVercel` / `ipFromCloudflare`, or your own function
   * reading a header your platform overwrites. Never the leftmost
   * X-Forwarded-For hop: a proxy that appends (nginx
   * `$proxy_add_x_forwarded_for`) leaves it under the client's control.
   */
  ip?: (req: Request) => string | undefined;
  /**
   * How many reverse proxies you run in front of this app. The client is the
   * X-Forwarded-For entry this many hops from the right (1 = the address
   * your one proxy saw). Ignored when `ip` is set.
   */
  trustedProxyHops?: number;
  /**
   * Silent sign-ins (default off). When on, a new attempt whose browser sent
   * its device-bound key proof (`X-Touchque-Browser`, added by `@touchque/web`
   * with `browserKey: true`) first asks Touchque whether anything about it is
   * new. If nothing is, your handler runs at once with no push
   * (`ctx.touchque.assurance.method === 'silent'`, `ctx.touchque.reasons`). Otherwise,
   * and on any error, the usual push starts and its approval makes the
   * browser known. `{ maxAgeSeconds }` sets your own limit on how long ago the
   * last phone approval in that browser may be.
   */
  silentSignIn?: boolean | SilentSignInOptions;
  /**
   * The page's Device risk identification. Default: the `X-Touchque-Device` header
   * (`@touchque/web` sends it), forwarded as it came on a new attempt (the push and the silent
   * check). The body is never read here, so your handler still can: to forward a form's
   * `touchque_request_id`, read it yourself (a function here). `false` forwards nothing.
   */
  deviceRisk?: DeviceRiskSource<Request>;
  /**
   * This route's pages always carry the Device risk tag: a request without the identification
   * is sent as `''` (`device_identification_missing`, measured only). Default false.
   */
  deviceRiskRequired?: boolean;
  /**
   * Your page runs the passkey step (`@touchque/web` with `touchqueRelay` mounted, so
   * `passkeys.approveLogin` works): when Touchque's risk check asks for a phishing-resistant
   * approval and the user has a passkey, the step is the passkey instead of a push. Default false.
   */
  passkeyCapable?: boolean;
  /**
   * Your app's own error shape for every answer of status 400 or more (401,
   * 403, 408, 423, 429, 500, 503); never for a 202 step or an approval. Gets
   * `{ status, code, message, touchque }`. What encodes to a JSON object (a
   * class instance, `toJSON()`, a Map as its entries) is sent with `touchque`
   * set to the step, so `@touchque/web` still sees the state; anything else
   * (string, number, array, null) is sent as it is, and `undefined` keeps the
   * default body. Status and headers stay the same. If it throws, or JSON
   * cannot encode the result, the default body is sent and the client's logger
   * gets the error.
   */
  errorBody?: (refusal: GuardRefusal) => unknown;
}

/** The X-Forwarded-For entry `hops` from the right, or undefined. */
export function forwardedFor(req: Request, hops: number): string | undefined {
  if (!Number.isInteger(hops) || hops < 1) return undefined;
  const parts = (req.headers.get('x-forwarded-for') || '').split(',').map((p) => p.trim()).filter(Boolean);
  return parts.length >= hops ? parts[parts.length - hops] : undefined;
}

/** Vercel overwrites `x-real-ip` with the address it accepted the connection from. */
export const ipFromVercel = (req: Request): string | undefined => req.headers.get('x-real-ip')?.trim() || undefined;

/** Cloudflare sets `cf-connecting-ip`; only use this when the origin accepts Cloudflare traffic only. */
export const ipFromCloudflare = (req: Request): string | undefined => req.headers.get('cf-connecting-ip')?.trim() || undefined;

export function withTouchque<Ctx = unknown>(
  action: string,
  handler: (req: Request, ctx: Ctx & { touchque: Approval }) => MaybePromise<Response>,
  options: WithTouchqueOptions,
): (req: Request, ctx?: Ctx) => Promise<Response> {
  return async (req: Request, ctx?: Ctx): Promise<Response> => {
    const client = adapterClient(options.client, getDefaultClient);
    let result: GuardResult;
    if (!client) {
      // No TQ_API_KEY / TQ_API_SECRET: a JSON answer, never a throw.
      result = withoutClient(await options.user(req));
    } else {
      const [user, details, referenceId, context, deviceRisk] = await Promise.all([
        options.user(req),
        options.details ? options.details(req) : undefined,
        options.referenceId ? options.referenceId(req) : undefined,
        options.context ? options.context(req) : undefined,
        // Header only: reading the body would consume it before the handler.
        deviceRiskInput(req, options.deviceRisk, options.deviceRiskRequired, () => [req.headers.get(GUARD_HEADERS.device)]),
      ]);
      const ip = options.ip ? options.ip(req) : forwardedFor(req, options.trustedProxyHops ?? 0);
      result = await runGuard(client, {
        user: user ?? undefined,
        action,
        details,
        referenceId: referenceId ?? undefined,
        context: context ?? undefined,
        ip,
        userAgent: req.headers.get('user-agent') ?? undefined,
        ...guardInputFromHeaders((name) => req.headers.get(name)),
        ...silentInputFromHeaders(options.silentSignIn, (name) => req.headers.get(name)),
        deviceRisk,
        passkeyCapable: options.passkeyCapable === true,
      });
    }
    if (result.approved) {
      return handler(req, { ...(ctx as Ctx), touchque: result.approved });
    }
    // What guardResponse() gives.
    const answer = await respond(result, options.errorBody, logOf(client));
    return new Response(JSON.stringify(answer.body), { status: answer.status, headers: { 'Content-Type': 'application/json', ...answer.headers } });
  };
}
